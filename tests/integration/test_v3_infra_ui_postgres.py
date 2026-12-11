"""V3-2 UI: Altyapi (imaj) sayfalari, R6 gizlenen sayi, XSS kacisi, Coverage + Blast Radius genislemeleri."""

from __future__ import annotations

import datetime as dt
import os
import sys
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

DATABASE_URL = os.environ.get("DATABASE_URL")
pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="DATABASE_URL ayarli degil (gercek Postgres gerekir)")

if DATABASE_URL:
    os.environ.setdefault("SESSION_COOKIE_SECURE", "false")
    from fastapi.testclient import TestClient

    from app.csrf import CSRF_COOKIE_NAME
    from app.main import app
    from core import auth
    from core.models import Image, ImageFinding, ImageFindingEvent, RepoImageRef, Repository, SystemHeartbeat, User

PASSWORD = "Str0ng!Passw0rd#2026"
D1 = "sha256:" + "a" * 64
XSS = "<script>alert(1)</script>"


@pytest.fixture()
def engine():
    eng = create_engine(DATABASE_URL, future=True)
    yield eng
    eng.dispose()


@pytest.fixture(autouse=True)
def _clean(engine):
    with engine.begin() as conn:
        for t in ("image_finding_events", "image_findings", "images", "repo_image_refs", "system_heartbeats", "findings",
                  "api_tokens", "audit_log", "sessions", "users", "repositories", "scan_runs", "advisory_mirror_syncs"):
            conn.execute(text(f"DELETE FROM {t}"))
    yield


def _client(engine):
    S = sessionmaker(bind=engine, future=True)
    with S() as s:
        s.add(User(username="viewer1", password_hash=auth.hash_password(PASSWORD), role="admin", is_active=True))  # sahiplikten bagimsiz: tum veri
        s.commit()
    c = TestClient(app)
    c.get("/login")
    tok = c.cookies.get(CSRF_COOKIE_NAME)
    r = c.post("/login", data={"username": "viewer1", "password": PASSWORD, "csrf_token": tok}, follow_redirects=False)
    assert r.status_code in (302, 303)
    return c


def _seed(engine):
    S = sessionmaker(bind=engine, future=True)
    now = dt.datetime.now(dt.timezone.utc)
    with S() as s:
        s.add(Repository(github_repo_id=1, full_name="acme/web", owner="acme", name="web", default_branch="main", visibility="private",
                         archived=False, fork=False, is_active=True))
        s.add(Image(digest=D1, status="ready", os_family="debian", os_name="10.13", eosl=True, component_count=84, size_bytes=5 * 1048576,
                    last_matched_at=now, last_match_status="success", pulled_at=now))
        s.add(Image(digest="sha256:" + "b" * 64, status="not_assessed", not_assessed_reason="registry_not_allowed"))
        s.add(RepoImageRef(repo_id=1, path="Dockerfile", blob_sha="x", kind="dockerfile", line_no=3, raw_ref="debian:10", image_name="docker.io/library/debian:10",
                           status="resolved", digest=D1, note="via_default_arg"))
        s.add(RepoImageRef(repo_id=1, path="svc/Dockerfile", blob_sha="y", kind="dockerfile", line_no=1, raw_ref="${BASE}", status="unresolved",
                           note="unset_variable:BASE"))
        s.add(RepoImageRef(repo_id=1, path="docker-compose.yml", blob_sha="z", kind="compose", line_no=5, raw_ref="evil.example.com/x:1",
                           image_name="evil.example.com/x:1", status="resolved", resolve_error="registry_not_allowed: evil.example.com"))
        s.add(SystemHeartbeat(component="image_scan", last_success_at=now, detail={}))
        s.add(SystemHeartbeat(component="mirror_trivy", last_success_at=now, detail={"updated_at": (now - dt.timedelta(hours=5)).isoformat()}))
        high = ImageFinding(image_digest=D1, pkg_key="pkg:deb/debian/openssl@1", pkg_class="os-pkgs", pkg_type="debian", package_name=XSS,
                            version="1", canonical_vulnerability_id="CVE-2099-0001", aliases=[], severity_cvss_score=9.8, kev=True,
                            fix_status="PATCH_AVAILABLE", fix_version="2", lifecycle_status="OPEN", baseline=True)
        low = ImageFinding(image_digest=D1, pkg_key="pkg:deb/debian/zlib@1", pkg_class="os-pkgs", pkg_type="debian", package_name="zlib",
                           version="1", canonical_vulnerability_id="CVE-2099-0002", aliases=[], severity_cvss_score=3.1,
                           fix_status="NO_FIX_YET", lifecycle_status="OPEN", baseline=True)
        s.add_all([high, low])
        s.flush()
        s.add(ImageFindingEvent(finding_id=high.id, event_type="CREATED", to_status="OPEN", reason="baseline"))
        s.commit()
        return high.id


def test_pages_require_login(engine):
    c = TestClient(app)
    for path in ("/infra", "/infra/images", f"/infra/images/{D1}", "/infra/findings", "/infra/findings/1"):
        r = c.get(path, follow_redirects=False)
        assert r.status_code in (302, 303, 401, 403), path


def test_overview_counts_and_health(engine):
    _seed(engine)
    r = _client(engine).get("/infra")
    assert r.status_code == 200
    assert "Açık imaj bulgusu" in r.text and "GECİKMİŞ" not in r.text
    assert "UNRESOLVED_REF" in r.text and "NOT_ASSESSED" in r.text and "EOL" in r.text


def test_overview_when_feature_never_ran_explains_it_is_off_by_default(engine):
    r = _client(engine).get("/infra")
    assert r.status_code == 200 and "varsayılan olarak <strong>kapalıdır</strong>" in r.text


def test_images_list_shows_friendly_names_and_scan_status(engine):
    _seed(engine)
    r = _client(engine).get("/infra/images")
    assert r.status_code == 200
    assert f'href="/infra/images/{D1}"' in r.text and "docker.io/library/debian" in r.text
    assert "EOL" in r.text and "Taranamadı" in r.text
    assert "<th>Sorumlular</th>" in r.text and "<th>Digest</th>" not in r.text
    assert "<th>Düzeltme yok</th>" not in r.text


def test_image_detail_default_view_hides_low_but_counts_and_show_all_opens(engine):
    _seed(engine)
    c = _client(engine)
    r = c.get(f"/infra/images/{D1}")
    assert r.status_code == 200 and "CVE-2099-0001" in r.text and "CVE-2099-0002" not in r.text
    assert "1</strong> bulgu bu görünümde gizli" in r.text
    r = c.get(f"/infra/images/{D1}?show=all")
    assert "CVE-2099-0002" in r.text and "Tümünü göster" not in r.text
    assert "svc/Dockerfile" not in r.text  # unresolved ref'in digest'i yok -> bu imajin kullanicisi degil


def test_untrusted_package_name_is_escaped_everywhere(engine):
    fid = _seed(engine)
    c = _client(engine)
    for path in (f"/infra/images/{D1}", "/infra/findings", f"/infra/findings/{fid}", "/blast-radius?q=CVE-2099-0001"):
        r = c.get(path)
        assert r.status_code == 200
        assert XSS not in r.text, path
    assert "&lt;script&gt;" in c.get(f"/infra/findings/{fid}").text


@pytest.mark.parametrize("digest", ["sha256:xyz", "..%2f..%2fetc", "sha256:" + "A" * 64, "sha256:" + "a" * 63, "abc"])
def test_bad_digest_is_404_not_500(engine, digest):
    assert _client(engine).get(f"/infra/images/{digest}").status_code == 404


def test_unknown_digest_and_finding_are_404(engine):
    c = _client(engine)
    assert c.get("/infra/images/sha256:" + "c" * 64).status_code == 404
    assert c.get("/infra/findings/999999").status_code == 404


def test_findings_list_filter_and_default_view(engine):
    _seed(engine)
    c = _client(engine)
    r = c.get("/infra/findings")
    assert "CVE-2099-0001" in r.text and "CVE-2099-0002" not in r.text and "bulgu bu görünümde gizli" in r.text
    assert "CVE-2099-0002" in c.get("/infra/findings?show=all").text
    assert "Bu filtreye uyan imaj bulgusu yok" in c.get("/infra/findings?status=RESOLVED").text
    assert c.get("/infra/findings?status=BOGUS").status_code == 200  # gecersiz filtre sessizce varsayilana doner


def test_coverage_shows_image_classes(engine):
    _seed(engine)
    r = _client(engine).get("/coverage")
    assert r.status_code == 200 and 'id="image-coverage"' in r.text
    assert "UNRESOLVED_REF" in r.text and "Değişken/ARG çözülemedi: BASE" in r.text
    assert "Registry izinli listede değil" in r.text and "NOT_ASSESSED" in r.text and "EOL tabanlı" in r.text


def test_blast_radius_includes_images_and_their_repos(engine):
    _seed(engine)
    r = _client(engine).get("/blast-radius?q=CVE-2099-0002")
    assert r.status_code == 200 and "Docker imajları" in r.text and D1[:19] in r.text and "acme/web" in r.text
    assert "1</strong> repo bu imajlara referans veriyor" in r.text


def test_blast_radius_without_query_still_renders(engine):
    assert _client(engine).get("/blast-radius").status_code == 200
