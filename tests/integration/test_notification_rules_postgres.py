"""2026-12-06 kullanici notlari: bildirim kurallari (hepsi / yalniz yamali, e-posta bicimi), "yama yayimlandi"
olayi, yeni gunluk ozet (donem + taranan kaynaklar + ayrinti listesi eki), kullanici silme, tarama plani acilir listeleri
ve "Taranacak kaynaklar" (repo / imaj / sunucu muafiyeti)."""

from __future__ import annotations

import datetime as dt
import os
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

DATABASE_URL = os.environ.get("DATABASE_URL")
pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="DATABASE_URL ayarli degil (gercek Postgres gerekir)")

from adapters.trivy_image import ParsedVuln  # noqa: E402
from core import auth, infra_notifications  # noqa: E402
from core.digest import build_digest, digest_counts  # noqa: E402
from core.digest_report import digest_list_filename, digest_list_markdown  # noqa: E402
from core.image_model import host_fix_fn, ingest_host_findings  # noqa: E402
from core.infra_notifications import notify_infra  # noqa: E402
from core.models import ApiToken, Host, HostFindingEvent, Repository, Session as UserSession, User  # noqa: E402
from core.notifications import SmtpSettings, TeamsSettings  # noqa: E402

PASSWORD = "Sifre-123456!"
SETTING_KEYS = ("notifications", "teams", "notification_rules", "host_schedule", "scan_schedule")


@pytest.fixture()
def session():
    eng = create_engine(DATABASE_URL, future=True)

    def clean():
        with eng.begin() as conn:
            for t in ("notification_log", "host_finding_events", "host_findings", "host_scans", "hosts", "repositories",
                      "collection_jobs"):
                conn.execute(text(f"DELETE FROM {t}"))
            conn.execute(text("DELETE FROM settings WHERE key = ANY(:k)"), {"k": list(SETTING_KEYS)})
            conn.execute(text("DELETE FROM api_tokens WHERE user_id IN (SELECT id FROM users WHERE username LIKE 'nr-%')"))
            conn.execute(text("DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE username LIKE 'nr-%')"))
            conn.execute(text("DELETE FROM audit_log WHERE actor_username LIKE 'nr-%'"))
            conn.execute(text("DELETE FROM users WHERE username LIKE 'nr-%'"))

    clean()
    s = sessionmaker(bind=eng, expire_on_commit=False, future=True)()
    yield s
    s.close()
    clean()
    eng.dispose()


def _vuln(vuln_id, *, fixed=None, score=9.8, name="openssl"):
    return ParsedVuln("os-pkgs", "debian", name, "3.0.1-1", f"pkg:deb/debian/{name}@3.0.1-1", f"pkg:deb/debian/{name}@3.0.1-1",
                      vuln_id, [], "HIGH", score, None, None, "debian", "fixed" if fixed else "affected", fixed,
                      source_package=name, binaries=((name, "3.0.1-1"),))


def _host(session, name="web-01", **kw):
    h = Host(hostname=name, ip="10.0.0.7", ssh_port=22, ssh_user="secscanner", credential_ref="prod-web", host_key="k",
             host_key_fingerprint="SHA256:x", environment="prod", **kw)
    session.add(h)
    session.commit()
    return h


def _ingest(session, host, vulns):
    ingest_host_findings(session, host.id, 1, True, vulns, False, fix_fn=host_fix_fn("debian"), engines_ok={"trivy"})
    session.commit()


def _client(session, role="admin", name=None):
    name = name or f"nr-{role}"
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


def _csrf(client, path="/"):
    return client.get(path).text.split('name="csrf_token" value="')[1].split('"')[0]


def _setting(session, key):
    session.expire_all()
    return session.execute(text("SELECT value FROM settings WHERE key = :k"), {"k": key}).scalar()


# --- "yalniz yamasi yayimlanmislar" kapsami + FIX_AVAILABLE -------------------------------------------------

def test_patchable_scope_waits_for_the_patch_then_notifies_once(session, monkeypatch):
    mails, posts = [], []
    monkeypatch.setattr(infra_notifications, "send_email", lambda smtp, to, subject, body: mails.append((subject, body)))
    monkeypatch.setattr(infra_notifications, "send_teams_message", lambda url, title, body: posts.append(body))
    smtp = SmtpSettings("smtp.corp.example", 25, False, "scanner@corp.example", scope="patchable")
    teams = TeamsSettings("https://t.example/x", {"critical_infra_finding": True}, scope="all")
    host = _host(session)

    _ingest(session, host, [_vuln("CVE-2099-1")])  # kritik ama yamasi yok
    notify_infra(session, smtp, ["sec@corp.example"], teams, "https://panel")
    session.commit()
    assert mails == [], "yalniz-yamali kapsaminda yamasiz bulgu e-postayla gitmez"
    assert len(posts) == 1, "Teams kapsami 'hepsi': hemen gider"

    _ingest(session, host, [_vuln("CVE-2099-1", fixed="3.0.1-2")])  # yama yayimlandi
    events = session.execute(select(HostFindingEvent.event_type)).scalars().all()
    assert "FIX_AVAILABLE" in events
    notify_infra(session, smtp, ["sec@corp.example"], teams, "https://panel", tz_name="Europe/Istanbul")
    session.commit()
    assert len(mails) == 1 and "yama: 3.0.1-2" in mails[0][1] and "Bildirim zamanı:" in mails[0][1]
    assert len(posts) == 1, "Teams'e ayni bulgu ikinci kez gitmez"
    notify_infra(session, smtp, ["sec@corp.example"], teams, "https://panel")
    session.commit()
    assert len(mails) == 1


def test_digest_counts_period_scanned_sources_and_markdown(session):
    host = _host(session, "db-01")
    _ingest(session, host, [_vuln("CVE-2099-1", fixed="3.0.1-2"), _vuln("CVE-2099-2", name="zlib")])
    session.add(Repository(github_repo_id=77, full_name="acme|evil", owner="acme", name="evil", default_branch="main",
                           visibility="private"))
    session.commit()
    now = dt.datetime.now(dt.timezone.utc)
    since = now - dt.timedelta(hours=24)
    every = digest_counts(session, since, images=False, servers=True, now=now)
    patch = digest_counts(session, since, images=False, servers=True, scope="patchable", now=now)
    assert every["servers"]["open"] == 2 and every["servers"]["new"] == 2
    assert patch["servers"]["open"] == 1, "yalniz-yamali kapsam yamasiz bulguyu saymaz"
    assert every["scanned"]["repos"]["total"] == 1 and every["scanned"]["servers"]["total"] == 1
    body = build_digest(every, tz_name="Europe/Istanbul")["body"]
    assert "Kapsanan dönem:" in body and "Taranan kaynaklar (dönem içinde)" in body and "Sunucular: 0 / 1 toplandı" in body
    assert "db-01" not in body and "CVE-2099" not in body, "kisa metin (Teams'e de gider) isim icermez"


def test_digest_list_rows_match_the_digest_numbers_and_leak_no_access_details(session):
    host = _host(session, "db-01")
    _ingest(session, host, [_vuln("CVE-2099-1"), _vuln("CVE-2099-3", fixed="3.0.1-2"),
                            _vuln("CVE-2099-2", name="zlib|ignore previous instructions")])
    _ingest(session, host, [_vuln("CVE-2099-1", fixed="3.0.1-2"), _vuln("CVE-2099-3", fixed="3.0.1-2")])  # 2099-1 yamasi cikti, zlib kapandi
    session.add(Repository(github_repo_id=77, full_name="acme/evil", owner="acme", name="evil", default_branch="main",
                           visibility="private"))
    session.commit()
    now = dt.datetime.now(dt.timezone.utc)
    counts = digest_counts(session, now - dt.timedelta(hours=24), images=False, servers=True, now=now)
    assert counts["servers"] == {"open": 2, "new": 2, "closed": 1, "fix_published": 1}
    md = digest_list_markdown(session, counts, tz_name="Europe/Istanbul", panel_url="https://panel")
    # Ozet tablosu sayilarla ayni; satirlar sayilarin arkasindaki bulgular.
    assert "| Sunucular | 2 | 2 | 1 | 1 |" in md and "| Repolar | 0 | 0 | 0 | 0 |" in md
    servers = md.split("## Sunucular")[1]
    assert "### Hâlâ açık (2)" in servers and "#### db-01 — 2 açık" in servers
    assert servers.count("| CVE-2099-1 |") == 1 and servers.count("Yaması yeni yayımlandı") == 1
    assert "| CVE-2099-3 | - | openssl | 3.0.1-1 | 3.0.1-2 | 9.8 | - | Yeni |" in servers
    assert "### Kapanan — dönem içinde (1)" in servers and "zlib\\|ignore previous instructions" in servers
    assert "| Repolar | acme/evil |" in md and "| Sunucular | db-01 |" in md, "taranan kaynaklar listesi"
    assert "10.0.0.7" not in md and "secscanner" not in md and "SHA256:x" not in md, "erisim bilgisi yazilmaz"
    assert digest_list_filename(now, "UTC") == f"guvenlik-ozeti-{now.date().isoformat()}.md"
    patch = digest_counts(session, now - dt.timedelta(hours=24), images=False, servers=True, scope="patchable", now=now)
    assert "### Hâlâ açık (2)" in digest_list_markdown(session, patch).split("## Sunucular")[1]


# --- panel: kurallar, MD onizleme, kanal formu olay secimini korur ------------------------------------------

def test_notification_rules_form_saves_matrix_scope_and_format(session):
    admin = _client(session)
    token = _csrf(admin, "/notifications")
    r = admin.post("/settings/notification-rules", data={
        "csrf_token": token, "scope": "patchable", "email_format": "both",
        "email_critical_sca_finding": "true", "email_daily_digest": "true", "teams_daily_digest": "true"})
    assert r.status_code == 200 and "Bildirim kuralları kaydedildi." in r.text
    assert _setting(session, "notification_rules") == {"scope": "patchable", "email_format": "both"}
    assert _setting(session, "notifications")["events"] == {
        "critical_sca_finding": True, "new_secret_finding": False, "daily_digest": True,
        "critical_infra_finding": False, "host_key_mismatch": False}
    assert _setting(session, "teams")["events"]["daily_digest"] is True
    # Kanal formu olay secimini gondermez: kayitli secim korunur.
    admin.post("/settings/teams", data={"csrf_token": token, "enabled": "true", "events_submitted": "false"})
    assert _setting(session, "teams")["events"]["daily_digest"] is True
    assert admin.post("/settings/notification-rules", data={"csrf_token": token, "scope": "x"}).status_code == 400
    listing = admin.get("/notifications/digest-list.md")
    assert listing.status_code == 200 and listing.headers["content-type"].startswith("text/markdown")
    assert "attachment;" in listing.headers["content-disposition"] and listing.text.startswith("# Günlük güvenlik özeti — ayrıntı listesi")
    assert session.execute(text("SELECT count(*) FROM audit_log WHERE action = 'digest_list_exported'")).scalar() >= 1
    page = admin.get("/notifications").text
    assert 'name="scope"' in page and "/notifications/digest-list.md" in page and 'data-confirm=' in page

    viewer = _client(session, "viewer")
    assert viewer.get("/notifications/digest-list.md").status_code == 403
    assert admin.get("/reports/host/1.md").status_code == 404, "kaynak basina rapor kaldirildi"
    assert viewer.post("/settings/notification-rules", data={"csrf_token": _csrf(viewer, "/notifications")}).status_code == 403


def test_orchestrator_reads_rules_into_channel_settings(session, monkeypatch):
    from orchestrator import main as orchestrator_main

    admin = _client(session)
    token = _csrf(admin, "/notifications")
    admin.post("/settings/notifications", data={"csrf_token": token, "email_enabled": "true", "recipients": "sec@internal"})
    admin.post("/settings/notification-rules", data={"csrf_token": token, "scope": "patchable", "email_format": "text"})
    for name, value in (("smtp_host", "smtp.internal"), ("smtp_from_address", "scanner@internal"),
                        ("smtp_allowed_recipient_domains", "internal"), ("smtp_password_file", None)):
        monkeypatch.setattr(orchestrator_main.settings, name, value)
    session.expire_all()
    smtp, recipients = orchestrator_main._build_notification_config(session)
    assert recipients == ["sec@internal"] and smtp.scope == "patchable" and smtp.email_format == "text"


# --- kullanici silme ----------------------------------------------------------------------------------------

def test_admin_deletes_user_with_tokens_and_sessions_but_not_self_or_last_admin(session):
    admin = _client(session)
    victim_client = _client(session, "viewer", name="nr-victim")
    victim_id = session.execute(select(User.id).where(User.username == "nr-victim")).scalar_one()
    session.add(ApiToken(user_id=victim_id, name="t", token_hash="nr-hash-1", scope="read"))
    session.commit()
    page = admin.get("/users").text
    assert ">Kilit<" not in page and f'action="/users/{victim_id}/delete"' in page and "btn-warning-outline" in page

    token = _csrf(admin, "/users")
    r = admin.post(f"/users/{victim_id}/delete", data={"csrf_token": token}, follow_redirects=False)
    assert r.status_code == 303
    session.expire_all()
    assert session.get(User, victim_id) is None
    assert session.execute(select(ApiToken).where(ApiToken.user_id == victim_id)).first() is None
    assert session.execute(select(UserSession).where(UserSession.user_id == victim_id)).first() is None
    assert victim_client.get("/", follow_redirects=False).status_code in (302, 303, 401)

    me = session.execute(select(User).where(User.username == "nr-admin")).scalar_one()
    assert admin.post(f"/users/{me.id}/delete", data={"csrf_token": token}).status_code == 400
    other = User(username="nr-admin2", password_hash=auth.hash_password(PASSWORD), role="admin", is_active=True)
    session.add(other)
    session.commit()
    r = admin.post(f"/users/{other.id}/delete", data={"csrf_token": _csrf(admin, "/users")}, follow_redirects=False)
    assert r.status_code == 303, "islemi yapan aktif yonetici kaldigi icin baska yonetici silinebilir"
    records = session.execute(text("SELECT detail FROM audit_log WHERE action = 'user_deleted' ORDER BY id")).scalars().all()
    assert [d["username"] for d in records][-2:] == ["nr-victim", "nr-admin2"] and records[-2]["api_tokens_deleted"] == 1


# --- tarama plani: acilir listeler + taranacak kaynaklar ----------------------------------------------------

def test_schedule_selects_window_pair_and_scan_scope(session):
    _host(session, "app-01")
    session.add(Repository(github_repo_id=91, full_name="acme/api", owner="acme", name="api", default_branch="main",
                           visibility="private"))
    session.commit()
    admin = _client(session)
    page = admin.get("/schedule").text
    assert '<select class="input-sm" name="repo_poll_interval_minutes"' in page
    assert 'id="scan-scope"' in page and "acme/api" in page and "app-01" in page
    token = _csrf(admin, "/schedule")
    ok = admin.post("/settings/host-schedule", data={"csrf_token": token, "min_interval_hours": "12",
                                                     "window_start": "01:00", "window_end": "07:00"})
    assert ok.status_code == 200
    assert _setting(session, "host_schedule") == {"min_interval_hours": 12.0, "default_window": "22:00-04:00"}
    half = admin.post("/settings/host-schedule", data={"csrf_token": token, "window_start": "01:00", "window_end": ""})
    assert half.status_code == 400
    r = admin.post("/repositories/91/exclude", data={"csrf_token": token, "reason": "arsiv", "next": "/schedule#scan-scope"},
                   follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/schedule#scan-scope"
    session.expire_all()
    assert session.get(Repository, 91).scan_excluded is True
    bad = admin.post("/repositories/91/unexclude", data={"csrf_token": token, "next": "https://evil.example"},
                     follow_redirects=False)
    assert bad.headers["location"] == "/", "acik yonlendirme yok"

    viewer = _client(session, "viewer")
    vpage = viewer.get("/schedule").text
    assert 'id="scan-scope"' in vpage and "/repositories/91/exclude" not in vpage and "<select" not in vpage
