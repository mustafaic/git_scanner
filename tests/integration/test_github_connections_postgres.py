"""GitHub baglantilari (2026-12-11): tek token'la cok repo. Gercek Postgres + sahte GitHub API (httpx.MockTransport).

Kapsam: onizleme -> secim -> ekleme -> secimden cikarma; liste modu (erisilemeyen repo); App reposuna dokunmama ve
eski tekil token reposunu tasima; hatali token; App kesfinin baglanti repolarini pasife almamasi; baglanti
reposu icin token cozumu; elle tetiklemenin taramayi zorlamasi; panel uclari (RBAC, dogrulama, secim, silme)."""

from __future__ import annotations

import datetime as dt
import os
import sys
from pathlib import Path

import httpx
import pytest
from cryptography.fernet import Fernet
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

DATABASE_URL = os.environ.get("DATABASE_URL")
pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="DATABASE_URL ayarli degil (gercek Postgres gerekir)")

from core import auth  # noqa: E402
from core.backup_crypto import encrypt_bytes  # noqa: E402
from core.models import (  # noqa: E402
    GithubConnection, GithubConnectionRepo, Job, Repository, RepoCredential, ScanTrigger, User,
)
from orchestrator.connections import connection_poll_batches, connections_due, sync_connection  # noqa: E402
from orchestrator.discovery import upsert_repositories  # noqa: E402
from orchestrator.github_auth import StaticTokenAuth, resolve_auth_for_repo  # noqa: E402
from orchestrator.triggers import consume_triggers_and_enqueue, record_trigger  # noqa: E402

API = "https://api.github.test"
NOW = dt.datetime(2026, 12, 11, 9, 0, tzinfo=dt.timezone.utc)
GOOD = "ghp_good_token_value"
IDS = list(range(7000, 7400))
PASSWORD = "Sifre-123456!"


def _repo(repo_id: int, full_name: str, archived: bool = False, fork: bool = False) -> dict:
    owner, name = full_name.split("/")
    return {"id": repo_id, "full_name": full_name, "name": name, "owner": {"login": owner},
            "default_branch": "main", "visibility": "private", "private": True, "archived": archived, "fork": fork}


class FakeGitHub:
    """GET /user, /user/repos, /repos/{owner}/{repo}. Yalniz GOOD token kabul edilir."""

    def __init__(self, repos):
        self.repos = list(repos)
        self.calls = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request.url.path)
        if request.headers.get("Authorization") != f"Bearer {GOOD}":
            return httpx.Response(401, json={"message": "Bad credentials"})
        path = request.url.path
        if path == "/user":
            return httpx.Response(200, json={"login": "scan-bot"},
                                  headers={"github-authentication-token-expiration": "2027-02-01 12:00:00 UTC"})
        if path == "/user/repos":
            page = int(request.url.params.get("page", "1"))
            return httpx.Response(200, json=self.repos if page == 1 else [])
        if path.startswith("/repos/"):
            full_name = path[len("/repos/"):]
            for repo in self.repos:
                if repo["full_name"].lower() == full_name.lower():
                    return httpx.Response(200, json=repo)
            return httpx.Response(404, json={"message": "Not Found"})
        return httpx.Response(500)

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self.handler))


@pytest.fixture()
def key():
    return Fernet.generate_key()


@pytest.fixture()
def session():
    eng = create_engine(DATABASE_URL, future=True)

    def clean():
        with eng.begin() as conn:
            conn.execute(text("DELETE FROM github_connections"))
            conn.execute(text("DELETE FROM jobs WHERE repo_id = ANY(:i)"), {"i": IDS})
            conn.execute(text("DELETE FROM scan_triggers WHERE repo_id = ANY(:i)"), {"i": IDS})
            conn.execute(text("DELETE FROM repo_credentials WHERE github_repo_id = ANY(:i)"), {"i": IDS})
            conn.execute(text("DELETE FROM repositories WHERE github_repo_id = ANY(:i)"), {"i": IDS})
            conn.execute(text("DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE username LIKE 'conn-%')"))
            conn.execute(text("DELETE FROM audit_log WHERE actor_username LIKE 'conn-%'"))
            conn.execute(text("DELETE FROM users WHERE username LIKE 'conn-%'"))

    clean()
    s = sessionmaker(bind=eng, expire_on_commit=False, future=True)()
    yield s
    s.rollback()
    s.close()
    clean()
    eng.dispose()


def _conn(session, key, mode="discover", token=GOOD, **extra) -> GithubConnection:
    conn = GithubConnection(name=extra.pop("name", f"acme-{mode}"), mode=mode, created_by_user_id=1,
                            encrypted_token=encrypt_bytes(token.encode(), key).decode("ascii"), **extra)
    session.add(conn)
    session.flush()
    return conn


def _rows(session, conn_id):
    return {r.full_name: r for r in session.execute(
        select(GithubConnectionRepo).where(GithubConnectionRepo.connection_id == conn_id)).scalars()}


def _sync(session, conn, key, gh, now=NOW):
    result = sync_connection(session, conn, API, key, http_client=gh.client(), now=now)
    session.commit()
    return result


def test_discover_preview_then_selection_adds_and_deselect_or_gone_deactivates(session, key):
    gh = FakeGitHub([_repo(7001, "acme/api"), _repo(7002, "acme/old", archived=True), _repo(7003, "other/web"),
                     _repo(7004, "acme/fork", fork=True)])
    conn = _conn(session, key)
    result = _sync(session, conn, key, gh)
    assert result.error is None and result.visible == 4
    assert conn.status == "preview" and conn.token_login == "scan-bot"
    assert conn.token_expires_at == dt.datetime(2027, 2, 1, 12, tzinfo=dt.timezone.utc)
    rows = _rows(session, conn.id)
    assert {n for n, r in rows.items() if r.selected} == {"acme/api", "other/web"}, "arsiv ve fork isaretsiz gelir"
    assert session.execute(select(Repository).where(Repository.connection_id == conn.id)).first() is None, \
        "onizlemede hicbir repo eklenmez"

    # Admin secimi: other/web cikarilir, baglanti etkinlesir.
    rows["other/web"].selected = False
    conn.status = "active"
    session.commit()
    result = _sync(session, conn, key, gh)
    assert result.added == [7001]
    repo = session.get(Repository, 7001)
    assert repo.discovered_via == "connection" and repo.connection_id == conn.id and repo.is_active
    assert session.get(Repository, 7003) is None
    jobs = session.execute(select(Job).where(Job.repo_id == 7001, Job.job_type == "repo_check")).scalars().all()
    assert len(jobs) == 1 and jobs[0].priority == 100

    # Degisim kontrolu: bu baglantinin token'i ile toplu sorgu.
    batches = connection_poll_batches(session, key)
    assert [(c, [r.github_repo_id for r in repos]) for c, _auth, repos in batches] == [(conn.id, [7001])]
    assert isinstance(batches[0][1], StaticTokenAuth) and batches[0][1].get_token() == GOOD

    # Sonradan acilan repo (auto_add_new) kendiliginden eklenir; token'in artik goremedigi repo pasife alinir.
    gh.repos = [_repo(7005, "acme/new")]
    result = _sync(session, conn, key, gh, now=NOW + dt.timedelta(hours=7))
    session.expire_all()
    assert _rows(session, conn.id)["acme/api"].state == "gone"
    assert session.get(Repository, 7001).is_active is False, "silinmez, pasif olur"
    assert session.get(Repository, 7005).is_active and result.added == [7005]


def test_list_mode_adopts_legacy_repo_skips_app_repo_and_reports_unreachable(session, key):
    session.add(Repository(github_repo_id=7101, full_name="acme/app-repo", owner="acme", name="app-repo",
                           default_branch="main", visibility="private", discovered_via="github_app"))
    session.add(Repository(github_repo_id=7102, full_name="acme/legacy", owner="acme", name="legacy",
                           default_branch="main", visibility="private", discovered_via="manual_pat"))
    session.flush()
    session.add(RepoCredential(github_repo_id=7102, encrypted_token="eski", added_by_user_id=1))
    conn = _conn(session, key, mode="list")
    for name in ("acme/app-repo", "acme/legacy", "acme/missing"):
        session.add(GithubConnectionRepo(connection_id=conn.id, full_name=name, selected=True))
    session.commit()
    gh = FakeGitHub([_repo(7101, "acme/app-repo"), _repo(7102, "acme/legacy")])

    result = _sync(session, conn, key, gh)
    assert conn.status == "active", "liste modu onizlemesiz etkinlesir"
    session.expire_all()
    app_repo, legacy = session.get(Repository, 7101), session.get(Repository, 7102)
    assert app_repo.discovered_via == "github_app" and app_repo.connection_id is None, "App reposuna dokunulmaz"
    assert legacy.discovered_via == "connection" and legacy.connection_id == conn.id
    assert session.get(RepoCredential, 7102) is None, "eski tekil token silinir, token baglantidan gelir"
    missing = _rows(session, conn.id)["acme/missing"]
    assert missing.state == "not_found" and "göremiyor" in missing.error
    assert result.added == [7102]

    auth = resolve_auth_for_repo(session, legacy, None, key)
    assert isinstance(auth, StaticTokenAuth) and auth.get_token() == GOOD


def test_bad_token_marks_connection_error_and_it_is_retried_later(session, key):
    conn = _conn(session, key, token="ghp_revoked")
    result = _sync(session, conn, key, FakeGitHub([_repo(7201, "acme/api")]))
    assert conn.status == "error" and "geçersiz" in conn.last_error and result.error == conn.last_error
    assert conn.id not in [c.id for c in connections_due(session, 6, NOW + dt.timedelta(hours=1))]
    assert conn.id in [c.id for c in connections_due(session, 6, NOW + dt.timedelta(hours=7))]
    # Anahtar degismisse (token cozulemiyor) ag cagrisi yapilmaz, anlasilir hata yazilir.
    gh = FakeGitHub([])
    sync_connection(session, conn, API, Fernet.generate_key(), http_client=gh.client(), now=NOW)
    assert "çözülemedi" in conn.last_error and gh.calls == []


def test_app_discovery_takes_over_connection_repo_and_never_deactivates_connection_repos(session, key):
    conn = _conn(session, key, status="active")
    for repo_id, name in ((7301, "acme/both"), (7302, "acme/only-token")):
        session.add(Repository(github_repo_id=repo_id, full_name=name, owner="acme", name=name.split("/")[1],
                               default_branch="main", visibility="private", discovered_via="connection",
                               connection_id=conn.id))
    session.commit()
    upsert_repositories(session, [_repo(7301, "acme/both")])
    session.commit()
    session.expire_all()
    both, only = session.get(Repository, 7301), session.get(Repository, 7302)
    assert both.discovered_via == "github_app" and both.connection_id is None and both.is_active
    assert only.discovered_via == "connection" and only.is_active, "App listesinde olmamasi normal"


def test_manual_trigger_forces_scan_but_poll_trigger_does_not(session):
    record_trigger(session, 7351, source="manual", note="panel:x")
    record_trigger(session, 7352, source="poll")
    session.commit()
    assert consume_triggers_and_enqueue(session, 20, now=NOW) >= 2  # baska testten kalan bekleyen tetikleme olabilir
    session.commit()
    payloads = dict(session.execute(select(Job.repo_id, Job.payload).where(Job.repo_id.in_((7351, 7352)))).all())
    assert payloads[7351] == {"force": True} and not payloads[7352].get("force")
    assert session.execute(select(ScanTrigger).where(ScanTrigger.repo_id.in_((7351, 7352)),
                                                     ScanTrigger.consumed_at.is_(None))).first() is None


# --- panel ------------------------------------------------------------------------------------------------

def _client(session, role="admin"):
    from fastapi.testclient import TestClient

    name = f"conn-{role}"
    if session.execute(select(User).where(User.username == name)).scalar_one_or_none() is None:
        session.add(User(username=name, password_hash=auth.hash_password(PASSWORD), role=role, is_active=True))
        session.commit()
    from app.main import app

    client = TestClient(app, base_url="https://testserver")
    client.__enter__()
    token = client.get("/login").text.split('name="csrf_token" value="')[1].split('"')[0]
    assert client.post("/login", data={"username": name, "password": PASSWORD, "csrf_token": token},
                       follow_redirects=False).status_code == 303
    return client


def _csrf(client, path="/repositories"):
    return client.get(path).text.split('name="csrf_token" value="')[1].split('"')[0]


def test_panel_connection_flow_is_admin_only_validated_and_never_stores_plain_token(session, key, monkeypatch):
    from app import routes_connections

    viewer = _client(session, "viewer")
    vtoken = _csrf(viewer)
    assert "GitHub bağlantıları" not in viewer.get("/repositories").text
    assert viewer.post("/repositories/connections", data={"csrf_token": vtoken, "name": "x", "token": "t"}).status_code == 403

    admin = _client(session)
    page = admin.get("/repositories").text
    assert "GitHub bağlantısı ekle" in page and 'id="scan-policy-line"' in page and "günde bir" in page
    token = _csrf(admin)
    # test-runner'da sifreleme anahtari yok: token hic yazilmaz, acik hata.
    no_key = admin.post("/repositories/connections", data={"csrf_token": token, "name": "acme", "token": GOOD})
    assert no_key.status_code == 400 and "REPO_TOKEN_ENCRYPTION_KEY_PATH" in no_key.text

    monkeypatch.setattr(routes_connections, "_repo_token_fernet_key", lambda: key)
    bad = admin.post("/repositories/connections", data={"csrf_token": token, "name": "acme", "token": GOOD,
                                                        "mode": "list", "repo_list": "acme/api\nbu-gecersiz"})
    assert bad.status_code == 400 and "bu-gecersiz" in bad.text and 'value="acme"' in bad.text
    assert GOOD not in bad.text, "token forma geri basilmaz"
    created = admin.post("/repositories/connections", follow_redirects=False, data={
        "csrf_token": token, "name": "acme", "token": GOOD, "mode": "list", "repo_list": "acme/api, ACME/API\nacme/web"})
    assert created.status_code == 303
    conn = session.execute(select(GithubConnection).where(GithubConnection.name == "acme")).scalar_one()
    assert created.headers["location"] == f"/repositories/connections/{conn.id}?done=created"
    assert conn.status == "pending" and GOOD not in conn.encrypted_token
    assert sorted(_rows(session, conn.id)) == ["acme/api", "acme/web"]
    dup = admin.post("/repositories/connections", data={"csrf_token": token, "name": "ACME", "token": GOOD})
    assert dup.status_code == 400 and "zaten var" in dup.text
    audit = session.execute(text("SELECT detail::text FROM audit_log WHERE action = 'github_connection_created'")).scalars().all()
    assert len(audit) == 1 and GOOD not in audit[0]

    detail = admin.get(f"/repositories/connections/{conn.id}?done=created")
    assert detail.status_code == 200 and "Doğrulanıyor" in detail.text and "data-auto-refresh" in detail.text
    assert viewer.get(f"/repositories/connections/{conn.id}").status_code == 403

    # Orchestrator dogrular (liste modu -> etkin), admin bir repoyu secimden cikarir.
    _sync(session, conn, key, FakeGitHub([_repo(7011, "acme/api"), _repo(7012, "acme/web")]))
    rows = _rows(session, conn.id)
    keep = rows["acme/api"].id
    saved = admin.post(f"/repositories/connections/{conn.id}/selection", data={"csrf_token": token, "selected": [keep]},
                       follow_redirects=False)
    assert saved.status_code == 303
    session.expire_all()
    rows = _rows(session, conn.id)
    assert rows["acme/api"].selected and not rows["acme/web"].selected
    assert session.get(GithubConnection, conn.id).sync_requested_at is not None
    listing = admin.get("/repositories").text
    assert "acme/api" in listing and ">acme<" in listing, "Kaynak sutununda baglanti adi"

    # Silme: token gider, repolar pasif kalir (bulgular silinmez).
    conn_id = conn.id
    gone = admin.post(f"/repositories/connections/{conn_id}/delete", data={"csrf_token": token}, follow_redirects=False)
    assert gone.status_code == 303
    session.expire_all()
    assert session.get(GithubConnection, conn_id) is None
    for repo_id in (7011, 7012):
        repo = session.get(Repository, repo_id)
        assert repo is not None and repo.is_active is False and repo.connection_id is None
