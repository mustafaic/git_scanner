"""V3-1 entegrasyon testleri: B1 (KEV/EPSS baglama), B2 (PyPI ad eslesmesi +
unmatched izi), B3 (ekosistem-bazli tazelik kapisi). Gercek Postgres gerekir."""

from __future__ import annotations

import datetime as dt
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

from core.enrichment import enrich_findings  # noqa: E402
from core.models import (  # noqa: E402
    AdvisoryMirrorSync, ComponentSnapshot, EpssScore, Finding, FindingEvent, KevEntry, Repository, ScanRun,
)
from core.worker_protocol import is_job_ready, read_job, write_result  # noqa: E402
from orchestrator.matching import current_ecosystems, is_advisory_data_fresh, run_immediate_match  # noqa: E402

DATABASE_URL = os.environ.get("DATABASE_URL")
pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="DATABASE_URL ayarli degil (gercek Postgres gerekir)")


@pytest.fixture()
def engine():
    eng = create_engine(DATABASE_URL, future=True)
    yield eng
    eng.dispose()


@pytest.fixture(autouse=True)
def _clean(engine):
    with engine.begin() as conn:
        for t in ("finding_sources", "finding_events", "findings", "component_snapshots", "scan_runs",
                  "advisory_mirror_syncs", "kev_entries", "epss_scores", "repositories"):
            conn.execute(text(f"DELETE FROM {t}"))
    yield


def _repo(session, repo_id=1):
    session.add(Repository(github_repo_id=repo_id, full_name=f"acme/r{repo_id}", owner="acme", name=f"r{repo_id}",
                           default_branch="main", visibility="private", archived=False, fork=False, is_active=True))
    session.flush()


def _finding(repo_id, vuln_id, aliases, **kw):
    return Finding(repo_id=repo_id, lockfile_path="package-lock.json", ecosystem="npm", purl=f"pkg:npm/x@1#{vuln_id}",
                   package_name="x", version="1", canonical_vulnerability_id=vuln_id, aliases=aliases,
                   verification_status="VERIFIED", lifecycle_status="OPEN", **kw)


# --- B1 ---------------------------------------------------------------------

def test_enrich_links_kev_and_epss_through_cve_alias_of_a_ghsa_finding(engine):
    sf = sessionmaker(bind=engine, future=True, expire_on_commit=False)
    with sf() as s:
        _repo(s)
        s.add_all([KevEntry(cve_id="CVE-2021-44228", date_added=dt.date(2021, 12, 10)),
                   EpssScore(cve_id="CVE-2021-44228", score=0.94, percentile=0.99, as_of_date=dt.date.today())])
        ghsa = _finding(1, "GHSA-jfh8-c2jp-5v3q", ["CVE-2021-44228"])
        ghsa_only = _finding(1, "GHSA-only-nocve", [])
        s.add_all([ghsa, ghsa_only])
        s.commit()
        stats = enrich_findings(s)
        s.commit()
        assert stats["kev_flipped"] == 1
        s.refresh(ghsa)
        s.refresh(ghsa_only)
        assert ghsa.kev is True and ghsa.kev_added_date == dt.date(2021, 12, 10)
        assert float(ghsa.epss_score) == pytest.approx(0.94)
        assert ghsa_only.kev is False and ghsa_only.epss_score is None  # CVE'siz: dogal sinir
        assert s.query(FindingEvent).filter_by(finding_id=ghsa.id, event_type="KEV_ADDED").count() == 1
        # idempotent: ikinci calistirma degisiklik uretmez, ikinci event yazmaz
        assert enrich_findings(s)["changed"] == 0
        s.commit()
        assert s.query(FindingEvent).filter_by(finding_id=ghsa.id, event_type="KEV_ADDED").count() == 1


# --- B3 ---------------------------------------------------------------------

def _mark(session, sources, age_days=0, succeeded=True):
    for src in sources:
        session.add(AdvisoryMirrorSync(source=src, succeeded=succeeded))
    session.commit()
    if age_days:
        old = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=age_days)
        session.execute(text("UPDATE advisory_mirror_syncs SET synced_at = :o"), {"o": old})
        session.commit()


def test_stale_osv_ecosystem_makes_data_not_fresh_even_if_kev_epss_fresh(engine):
    sf = sessionmaker(bind=engine, future=True)
    with sf() as s:
        _mark(s, ["kev", "epss"])
        assert is_advisory_data_fresh(s, 3600) is True                    # v2 davranisi: taze
        assert is_advisory_data_fresh(s, 3600, ["npm"]) is False          # V3: osv-npm hic yok -> taze DEGIL
        _mark(s, ["osv-npm"])
        assert is_advisory_data_fresh(s, 3600, ["npm"]) is True
        assert is_advisory_data_fresh(s, 3600, ["npm", "PyPI"]) is False  # osv-PyPI yok


def test_failed_osv_sync_does_not_count_as_fresh(engine):
    sf = sessionmaker(bind=engine, future=True)
    with sf() as s:
        _mark(s, ["kev", "epss"])
        _mark(s, ["osv-npm"], succeeded=False)
        assert is_advisory_data_fresh(s, 3600, ["npm"]) is False


# --- B2 uctan uca -----------------------------------------------------------

def _osv_pypi(name_in_osv: str) -> bytes:
    vuln = {
        "id": "GHSA-aaaa-bbbb-cccc", "aliases": ["CVE-2019-14234"],
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"}],
        "affected": [{"package": {"name": name_in_osv, "ecosystem": "PyPI"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.2.4"}]}]}],
    }
    pkg = {"package": {"name": name_in_osv, "version": "2.2.0", "ecosystem": "PyPI", "purl": "pkg:pypi/django@2.2.0"},
           "groups": [], "vulnerabilities": [vuln]}
    return json.dumps({"results": [{"source": {"path": "x", "type": "lockfile"}, "packages": [pkg]}]}).encode()


class _Stub(threading.Thread):
    def __init__(self, d, out):
        super().__init__(daemon=True)
        self.d, self.out, self._s = d, out, threading.Event()

    def run(self):
        while not self._s.is_set():
            if is_job_ready(self.d) and read_job(self.d).job_kind == "osv_scan":
                write_result(self.d, exit_code=1, stdout=self.out, stderr=b"")
            time.sleep(0.05)

    def stop(self):
        self._s.set()


def _pipfile_snapshot(session, name):
    _repo(session)
    run = ScanRun(run_type="extraction", repo_id=1, status="success")
    session.add(run)
    session.flush()
    session.add(ComponentSnapshot(repo_id=1, lockfile_path="Pipfile.lock", lockfile_blob_sha="b1", scan_run_id=run.id,
                                  ecosystem="PyPI", name=name, version="2.2.0", scope="prod", relation="direct",
                                  purl=f"pkg:pypi/{name}@2.2.0", is_current=True))
    session.commit()


def test_pipfile_django_finding_is_not_silently_dropped(engine, tmp_path):
    sf = sessionmaker(bind=engine, future=True, expire_on_commit=False)
    with sf() as s:
        _pipfile_snapshot(s, "Django")  # Pipfile.lock adi yazildigi gibi
    w = _Stub(tmp_path, _osv_pypi("django"))  # OSV-Scanner normalize eder
    w.start()
    try:
        with sf() as s:
            run = run_immediate_match(s, tmp_path, "/x", "/x", 1, "Pipfile.lock", "b1", b"{}", db_is_fresh=True, is_baseline=True)
            s.commit()
    finally:
        w.stop()
    assert run.details["created"] == 1
    assert "unmatched_vulnerable_packages" not in run.details
    with sf() as s:
        f = s.query(Finding).one()
    assert f.package_name == "Django"  # depolanan ad degismedi


def test_truly_unmatched_osv_package_is_surfaced_in_scan_run(engine, tmp_path):
    sf = sessionmaker(bind=engine, future=True, expire_on_commit=False)
    with sf() as s:
        _pipfile_snapshot(s, "completely-other-name")
    w = _Stub(tmp_path, _osv_pypi("django"))
    w.start()
    try:
        with sf() as s:
            run = run_immediate_match(s, tmp_path, "/x", "/x", 1, "Pipfile.lock", "b1", b"{}", db_is_fresh=True)
            s.commit()
    finally:
        w.stop()
    assert run.details["unmatched_vulnerable_packages"] == 1
    assert run.details["unmatched_sample"] == ["PyPI:django@2.2.0"]


def test_current_ecosystems_scopes_by_repo(engine):
    sf = sessionmaker(bind=engine, future=True)
    with sf() as s:
        _pipfile_snapshot(s, "Django")
        assert current_ecosystems(s, 1) == ["PyPI"] and current_ecosystems(s, 999) == []
