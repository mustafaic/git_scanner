"""R8: CVE'siz advisory'ler (RUSTSEC / MAL / GO / GHSA-only) bulgu URETIR ve her yerde gorunur.

Golden cikti: GERCEK osv-scanner 2.7.0 + gercek offline OSV DB ile uretildi
(tests/fixtures/osv_scanner/golden_noncve_ids_output.json). V3 kapsam karari:
'CVE' = ecosystem/vendor advisory'lerin TAMAMI, CVE- onekine gore filtreleme YOK."""

from __future__ import annotations

import json
import os
import sys
import threading
import time
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.lockfile_parser import display_vulnerability_id  # noqa: E402
from core.models import ComponentSnapshot, Finding, Repository, ScanRun  # noqa: E402
from core.worker_protocol import is_job_ready, read_job, write_result  # noqa: E402
from orchestrator.matching import run_daily_match  # noqa: E402

DATABASE_URL = os.environ.get("DATABASE_URL")
pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="DATABASE_URL ayarli degil (gercek Postgres gerekir)")

GOLDEN_PATH = Path(__file__).resolve().parents[1] / "fixtures" / "osv_scanner" / "golden_noncve_ids_output.json"
GOLDEN = GOLDEN_PATH.read_bytes()
GOLDEN_DOC = json.loads(GOLDEN)

# (ekosistem, ad, kilit dosyasi, beklenen kimlik onekleri)
EXPECTED = {
    "RUSTSEC-2016-0005": ("crates.io", "rust-crypto", "Cargo.lock"),
    "RUSTSEC-2018-0014": ("crates.io", "chan", "Cargo.lock"),
    "MAL-2026-5314": ("PyPI", "embiggen", "requirements.txt"),
    "GO-2023-2334": ("Go", "github.com/square/go-jose", "go.mod"),
    "GHSA-2qc6-mcvw-92cw": ("RubyGems", "nokogiri", "Gemfile.lock"),
}


class _Stub(threading.Thread):
    def __init__(self, d):
        super().__init__(daemon=True)
        self.d, self._s = d, threading.Event()

    def run(self):
        while not self._s.is_set():
            if is_job_ready(self.d) and read_job(self.d).job_kind == "osv_scan":
                write_result(self.d, exit_code=1, stdout=GOLDEN, stderr=b"")
            time.sleep(0.05)

    def stop(self):
        self._s.set()


@pytest.fixture()
def engine():
    eng = create_engine(DATABASE_URL, future=True)
    yield eng
    eng.dispose()


@pytest.fixture(autouse=True)
def _clean(engine):
    with engine.begin() as conn:
        for t in ("finding_sources", "finding_events", "findings", "component_snapshots", "scan_runs", "repositories",
                  "sessions", "api_tokens", "audit_log", "users"):
            conn.execute(text(f"DELETE FROM {t}"))
    yield


def _seed_components(session):
    session.add(Repository(github_repo_id=1, full_name="acme/polyglot", owner="acme", name="polyglot",
                           default_branch="main", visibility="private", archived=False, fork=False, is_active=True))
    run = ScanRun(run_type="extraction", repo_id=1, status="success")
    session.add(run)
    session.flush()
    for pkg in GOLDEN_DOC["results"][0]["packages"]:
        p = pkg["package"]
        lockfile = next(v[2] for v in EXPECTED.values() if v[1] == p["name"])
        session.add(ComponentSnapshot(repo_id=1, lockfile_path=lockfile, lockfile_blob_sha=f"b-{lockfile}", scan_run_id=run.id,
                                      ecosystem=p["ecosystem"], name=p["name"], version=p["version"], scope="prod",
                                      relation="direct", purl=p.get("purl"), is_current=True))
    session.commit()


def _run(engine, tmp_path):
    sf = sessionmaker(bind=engine, future=True, expire_on_commit=False)
    with sf() as s:
        _seed_components(s)
    w = _Stub(tmp_path)
    w.start()
    try:
        with sf() as s:
            run = run_daily_match(s, tmp_path, "/x", "/x", db_is_fresh=True)
            s.commit()
    finally:
        w.stop()
    return sf, run


def test_non_cve_advisories_become_findings_with_ids_preserved(engine, tmp_path):
    sf, run = _run(engine, tmp_path)
    assert run.status == "success" and run.details["created"] == len(EXPECTED)
    assert "unmatched_vulnerable_packages" not in run.details
    with sf() as s:
        by_id = {f.canonical_vulnerability_id: f for f in s.query(Finding).all()}
    assert set(by_id) == set(EXPECTED)
    for vid, (eco, name, lock) in EXPECTED.items():
        f = by_id[vid]
        assert (f.ecosystem, f.package_name, f.lockfile_path) == (eco, name, lock)
        assert not any(a.startswith("CVE-") for a in [f.canonical_vulnerability_id, *f.aliases])  # CVE'siz
        assert display_vulnerability_id(f.canonical_vulnerability_id, f.aliases) == vid           # gosterimde de korunur
        assert f.lifecycle_status == "OPEN" and f.ref == "@default"
    # kotu amacli paket + skorsuz kayitlar "inceleme gerekir" olur, DUSURULMEZ
    assert by_id["MAL-2026-5314"].verification_status == "NEEDS_REVIEW"


def test_non_cve_findings_visible_in_default_view_listing_export_and_search(engine, tmp_path):
    from fastapi.testclient import TestClient

    from app.csrf import CSRF_COOKIE_NAME
    from app.main import app
    from core import auth
    from core.models import User

    sf, _ = _run(engine, tmp_path)
    with sf() as s:
        s.add(User(username="v1", password_hash=auth.hash_password("Str0ng!Passw0rd#2026"), role="admin", is_active=True))  # sahiplikten bagimsiz: tum veri
        s.commit()
        scored_low = {f.canonical_vulnerability_id for f in s.query(Finding).all()
                      if f.severity_cvss_score is not None and float(f.severity_cvss_score) < 7}
    client = TestClient(app)
    client.get("/login")
    r = client.post("/login", data={"username": "v1", "password": "Str0ng!Passw0rd#2026", "csrf_token": client.cookies.get(CSRF_COOKIE_NAME)},
                    follow_redirects=False)
    assert r.status_code in (302, 303)

    page_all = client.get("/findings?show=all").text
    for vid in EXPECTED:
        assert vid in page_all, f"{vid} /findings?show=all icinde yok"
    page_default = client.get("/findings?view=risk").text  # R6 yuksek risk gorunumu
    for vid in EXPECTED:
        # R6: gizli olabilecek tek durum CVSS<7 skorlu kayit; skorsuz/NEEDS_REVIEW olanlar HER ZAMAN gorunur
        assert vid in page_default or vid in scored_low
    csv = client.get("/findings/export.csv").text
    for vid in EXPECTED:
        assert vid in csv
    for vid in ("RUSTSEC-2016-0005", "MAL-2026-5314", "GO-2023-2334"):
        assert vid in client.get(f"/blast-radius?q={vid}").text, f"blast radius {vid} bulamadi"
