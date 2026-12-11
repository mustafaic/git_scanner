"""Otomatik sahip atama (2026-12-11, gercek Postgres): repoda en cok commit atan kisi sahip olur; elle atama
kazanir; oneri / otomatik mod; kilit; eslestirme sayfasi; orchestrator veri cekisi."""

from __future__ import annotations

import datetime as dt
import os
import sys
from pathlib import Path

import httpx
import pytest
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

DATABASE_URL = os.environ.get("DATABASE_URL")
pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="DATABASE_URL ayarli degil (gercek Postgres gerekir)")

if DATABASE_URL:
    from core import owner_assignment as oa
    from core.access import KIND_REPO, scope_for_user, set_owned
    from core.models import RepoContributor, Repository, ResourceOwner, User
    from orchestrator import owner_sync
    from tests.integration.test_resource_owners_postgres import _csrf, _login, _user

_TABLES = ("notification_log", "resource_owners", "repo_contributors", "finding_events", "finding_sources", "findings",
           "secret_findings", "scan_runs", "scan_triggers", "api_tokens", "audit_log", "sessions", "users", "repositories",
           "settings")


@pytest.fixture()
def engine():
    eng = create_engine(DATABASE_URL, future=True)
    yield eng
    eng.dispose()


@pytest.fixture(autouse=True)
def _clean(engine):
    def wipe():
        with engine.begin() as conn:
            for t in _TABLES:
                conn.execute(text(f"DELETE FROM {t}"))
    wipe()
    yield
    wipe()


@pytest.fixture()
def db(engine):
    s = sessionmaker(bind=engine, future=True, expire_on_commit=False)()
    yield s
    s.close()


def _repo(db, rid, name):
    db.add(Repository(github_repo_id=rid, full_name=f"acme/{name}", owner="acme", name=name, default_branch="main",
                      visibility="private", archived=False, fork=False, is_active=True))
    db.commit()


def _contrib(db, rid, rows):
    db.execute(text("DELETE FROM repo_contributors WHERE repo_id = :r"), {"r": rid})
    for login, n in rows:
        db.add(RepoContributor(repo_id=rid, login=login, contributions=n))
    db.commit()


def _owners(db, rid):
    db.expire_all()
    return sorted((u.username, o.source) for o, u in db.execute(
        select(ResourceOwner, User).join(User, User.id == ResourceOwner.user_id).where(
            ResourceOwner.resource_type == KIND_REPO, ResourceOwner.resource_key == str(rid))).all())


def _setup(db, mode="auto", **kw):
    ali = _user(db, "ali")
    veli = _user(db, "veli")
    ali.github_login, veli.github_login = "Ali-Y", "veli-k"
    db.commit()
    oa.save_settings(db, mode, kw.get("fallback", True))
    db.commit()
    return ali, veli


def test_auto_mode_assigns_the_top_committer_and_follows_a_new_leader(db):
    _setup(db)
    _repo(db, 1, "api")
    _contrib(db, 1, [("ali-y", 90), ("veli-k", 20), ("ghost", 5)])
    oa.run_auto_assignment(db)
    db.commit()
    assert _owners(db, 1) == [("ali", "auto")]
    # Lider degisir (veli %60 -> %200): sahip tasinir.
    _contrib(db, 1, [("veli-k", 200), ("ali-y", 90)])
    changes = oa.run_auto_assignment(db)
    db.commit()
    assert _owners(db, 1) == [("veli", "auto")]
    assert changes == [{"repo": "acme/api", "repo_id": 1, "added": ["veli"], "removed": ["ali"]}]
    assert oa.run_auto_assignment(db) == [], "ikinci calistirma bir sey degistirmez (idempotent)"


def test_suggest_mode_changes_nothing_until_approved(db):
    _setup(db, mode="suggest")
    _repo(db, 1, "api")
    _contrib(db, 1, [("ali-y", 40)])
    assert oa.run_auto_assignment(db) == [] and _owners(db, 1) == []
    plans = oa.plan_repos(db)
    assert [p.status for p in plans] == ["suggest"] and plans[0].candidates[0].user.username == "ali"
    oa.apply_plan(db, plans)
    db.commit()
    assert _owners(db, 1) == [("ali", "auto")]


def test_manual_assignment_always_wins_and_removing_an_auto_owner_locks_the_repo(db):
    ali, veli = _setup(db)
    _repo(db, 1, "api")
    _repo(db, 2, "web")
    _contrib(db, 1, [("ali-y", 50)])
    _contrib(db, 2, [("ali-y", 50)])
    oa.run_auto_assignment(db)
    db.commit()
    assert _owners(db, 1) == [("ali", "auto")]
    # Yonetici baska birini ELLE atar: otomatik sahip kalkar, otomatik atama o repoya dokunmaz.
    set_owned(db, veli.id, KIND_REPO, ["1"])
    db.commit()
    assert _owners(db, 1) == [("veli", "manual")]
    oa.run_auto_assignment(db)
    db.commit()
    assert _owners(db, 1) == [("veli", "manual")]
    # 2. repoda ali hala OTOMATIK sahip; tum repolarini elle bosaltmak (formu temizlemek) o repoyu kilitler.
    assert _owners(db, 2) == [("ali", "auto")] and db.get(Repository, 1).owner_locked is False
    set_owned(db, ali.id, KIND_REPO, [])
    db.commit()
    assert db.get(Repository, 2).owner_locked is True and _owners(db, 2) == []


def test_removing_an_auto_assigned_owner_by_hand_locks_the_repo(db):
    ali, _veli = _setup(db)
    _repo(db, 1, "api")
    _contrib(db, 1, [("ali-y", 50)])
    oa.run_auto_assignment(db)
    db.commit()
    set_owned(db, ali.id, KIND_REPO, [])
    db.commit()
    db.expire_all()
    assert db.get(Repository, 1).owner_locked is True and _owners(db, 1) == []
    oa.run_auto_assignment(db)
    db.commit()
    assert _owners(db, 1) == [], "kilitli repoya otomatik atama eklemez"
    assert oa.plan_repos(db)[0].status == "locked"


def test_repo_without_matching_person_is_reported_with_the_unmapped_leader(db):
    _setup(db, fallback=False)
    _repo(db, 1, "legacy")
    _contrib(db, 1, [("left-company", 300), ("ali-y", 2)])
    plan = oa.plan_repos(db)[0]
    assert plan.status == "no_match" and plan.top_unmapped == "left-company"
    assert oa.unmapped_authors(db)[0]["login"] == "left-company"
    _repo(db, 2, "fresh")
    assert [p.status for p in oa.plan_repos(db) if p.repo.github_repo_id == 2] == ["no_data"]


def test_github_login_is_unique_case_insensitively(db):
    ali, veli = _setup(db)
    assert oa.set_github_login(db, veli, "ALI-y") is not None, "baska kullanicida var"
    assert oa.set_github_login(db, ali, "ali-y") is None, "kendi adini yeniden yazabilir"
    assert oa.set_github_login(db, veli, "") is None and veli.github_login is None


def test_owner_gets_visibility_of_the_repo_only_after_assignment(db):
    ali, _ = _setup(db)
    _repo(db, 1, "api")
    assert scope_for_user(db, ali).empty
    _contrib(db, 1, [("ali-y", 50)])
    oa.run_auto_assignment(db)
    db.commit()
    assert scope_for_user(db, ali).can_repo(1)


def test_panel_flow_settings_mapping_and_approval(db):
    _user(db, "boss", role="admin")
    ali = _user(db, "ali")
    _repo(db, 1, "api")
    _contrib(db, 1, [("ali-y", 70)])
    c = _login("boss")
    page = c.get("/owners")
    assert page.status_code == 200 and "ali-y" in page.text and "Eşleşme yok" in page.text
    token = _csrf(c)
    r = c.post("/owners/settings", data={"csrf_token": token, "mode": "suggest", "fallback": "true"},
               follow_redirects=False)
    assert r.status_code == 303
    assert oa.assignment_settings(db)["mode"] == "suggest" and oa.sync_state(db)["status"] == "pending", \
        "kural acilinca commit verisi yenileme istegi de kaydedilir"
    # Eslestirme: eslesmeyen yazar -> panel kullanicisi.
    c.post("/owners/map", data={"csrf_token": token, "login": ["ali-y"], "user_id": [str(ali.id)]})
    db.expire_all()
    assert db.get(User, ali.id).github_login == "ali-y"
    page = c.get("/owners").text
    assert "Bekleyen 1 öneriyi uygula" in page and "ali (ali-y, 70 commit)" in page
    c.post("/owners/apply", data={"csrf_token": token})
    assert _owners(db, 1) == [("ali", "auto")]
    audit = db.execute(text("SELECT action FROM audit_log WHERE action IN ('owner_assigned','owner_github_logins_mapped')")).scalars().all()
    assert "owner_assigned" in audit and "owner_github_logins_mapped" in audit
    # Kilitle / kilidi ac.
    c.post("/owners/repos/1/lock", data={"csrf_token": token})
    db.expire_all()
    assert db.get(Repository, 1).owner_locked is True
    # Goruntuleyici sayfayi goremez.
    viewer = _login("ali")
    assert viewer.get("/owners").status_code == 403
    assert viewer.post("/owners/apply", data={"csrf_token": _csrf(viewer)}).status_code == 403


def test_user_resources_form_sets_login_and_marks_auto_owned_repos(db):
    _setup(db)
    boss = _user(db, "boss", role="admin")
    ali = db.execute(select(User).where(User.username == "ali")).scalar_one()
    _repo(db, 1, "api")
    _contrib(db, 1, [("ali-y", 50)])
    oa.run_auto_assignment(db)
    db.commit()
    c = _login("boss")
    html = c.get(f"/users/{ali.id}/resources").text
    assert 'name="github_login"' in html and 'value="Ali-Y"' in html and ">otomatik<" in html
    token = _csrf(c)
    r = c.post(f"/users/{ali.id}/resources", data={"csrf_token": token, "email": "", "github_login": "bad name",
                                                    "repo": ["1"]})
    assert r.status_code == 400 and "GitHub kullanıcı adı geçersiz" in r.text
    r = c.post(f"/users/{ali.id}/resources", data={"csrf_token": token, "email": "", "repo": ["1"]},
               follow_redirects=False)
    assert r.status_code == 303
    db.expire_all()
    assert db.get(User, ali.id).github_login == "Ali-Y", "alan formda yoksa eslesme korunur"
    assert _owners(db, 1) == [("ali", "auto")], "kaydetmek otomatik sahibi elle sahibe cevirmez"


def test_orchestrator_fetch_stores_contributors_and_skips_failures(db, monkeypatch):
    _setup(db)
    _repo(db, 1, "api")
    _repo(db, 2, "broken")
    now = dt.datetime.now(dt.timezone.utc)

    def fake_fetch(api, token, full_name, client=None, *, repo_id=None):
        assert repo_id == (2 if full_name.endswith("broken") else 1)
        if full_name.endswith("broken"):
            raise httpx.ConnectError("boom")
        return [("ali-y", 12), ("veli-k", 7)]

    monkeypatch.setattr(owner_sync, "fetch_contributors", fake_fetch)
    monkeypatch.setattr(owner_sync, "PAUSE_SECONDS", 0)
    result = owner_sync.sync_contributors(db, "https://api.github.com", lambda s, r: "tok", now, pause=0)
    db.commit()
    assert result == {"checked": 1, "failed": 1}
    assert [(c.login, c.contributions) for c in db.execute(select(RepoContributor).order_by(RepoContributor.login)).scalars()] \
        == [("ali-y", 12), ("veli-k", 7)]
    assert db.get(Repository, 1).contributors_synced_at is not None and db.get(Repository, 2).contributors_synced_at is None
    # Taze veri tekrar cekilmez; basarisiz repo yeniden denenir.
    assert [r.full_name for r in owner_sync.due_repos(db, now)] == ["acme/broken"]
    # Elle istek "istekten sonra cekilmemis" repolari secer.
    assert len(owner_sync.due_repos(db, now, older_than=now + dt.timedelta(seconds=1))) == 2


def test_sync_request_is_not_duplicated_and_deleting_a_repo_removes_its_contributors(db):
    _user(db, "boss", role="admin")
    assert oa.request_sync(db, "boss") is True and oa.request_sync(db, "boss") is False
    db.commit()
    _repo(db, 1, "api")
    _contrib(db, 1, [("ali-y", 3)])
    db.execute(text("DELETE FROM repositories WHERE github_repo_id = 1"))
    db.commit()
    assert db.execute(text("SELECT count(*) FROM repo_contributors")).scalar() == 0

def test_create_user_can_link_github_and_reject_case_insensitive_duplicates(db):
    _user(db, "boss", role="admin")
    client = _login("boss")
    token = _csrf(client)
    response = client.post("/users", data={"csrf_token": token, "username": "deniz",
                                           "password": "Strong-Pass-2026!", "role": "viewer",
                                           "github_login": "https://github.com/deniz-dev"}, follow_redirects=False)
    person = db.scalar(select(User).where(User.username == "deniz"))
    assert response.status_code == 303 and response.headers["location"] == f"/users/{person.id}/resources"
    assert person.github_login == "deniz-dev"

    duplicate = client.post("/users", data={"csrf_token": token, "username": "ece",
                                            "password": "Strong-Pass-2026!", "role": "viewer",
                                            "github_login": "@DENIZ-dev"})
    assert duplicate.status_code == 400
    assert 'value="ece"' in duplicate.text
    assert "Strong-Pass-2026!" not in duplicate.text
    assert db.scalar(select(User).where(User.username == "ece")) is None


def test_resource_assignment_keeps_two_people_and_can_remove_one(db):
    _setup(db)
    _user(db, "boss", role="admin")
    _repo(db, 1, "api")
    _repo(db, 2, "web")
    _contrib(db, 1, [("ali-y", 50)])
    oa.run_auto_assignment(db)
    db.commit()
    ali = db.scalar(select(User).where(User.username == "ali"))
    veli = db.scalar(select(User).where(User.username == "veli"))
    client = _login("boss")
    token = _csrf(client)
    url = "/users/resource-owners"
    response = client.post(url, data={"csrf_token": token, "resource": "repo:1",
                                      "user_id": [str(ali.id), str(veli.id)]})
    assert response.status_code == 200 and "Sorumlular" in response.text
    assert _owners(db, 1) == [("ali", "manual"), ("veli", "manual")]
    assert _owners(db, 2) == []
    response = client.post(url, data={"csrf_token": token, "resource": "repo:1", "user_id": str(veli.id)})
    assert response.status_code == 200
    assert _owners(db, 1) == [("veli", "manual")]
    viewer = _login("ali")
    assert viewer.get(url).status_code == 403
    assert viewer.post(url, data={"csrf_token": _csrf(viewer), "resource": "repo:1"}).status_code == 403


def test_legacy_disabled_rule_and_threshold_become_suggestions(db):
    from core.settings_store import set_setting
    _setup(db)
    set_setting(db, oa.OWNER_ASSIGNMENT_KEY, {"mode": "off", "min_commits": 300, "fallback": True})
    _repo(db, 1, "small")
    _contrib(db, 1, [("ali-y", 1)])
    assert oa.assignment_settings(db) == {"mode": "suggest", "fallback": True}
    assert oa.run_auto_assignment(db) == []
    assert oa.plan_repos(db)[0].status == oa.STATUS_SUGGEST
    oa.save_settings(db, "auto", True)
    oa.run_auto_assignment(db)
    db.commit()
    assert _owners(db, 1) == [("ali", "auto")]
    _contrib(db, 1, [("veli-k", 101), ("ali-y", 100)])
    oa.run_auto_assignment(db)
    db.commit()
    assert _owners(db, 1) == [("veli", "auto")]
