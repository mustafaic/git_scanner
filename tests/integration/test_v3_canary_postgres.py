"""R7 canary testleri. Golden cikti GERCEK osv-scanner 2.7.0 + sentetik advisory
ile izole worker konteynerinde uretildi (bkz. docs/V3_ANALYSIS.md / PERF.md)."""

from __future__ import annotations

import io
import json
import os
import sys
import threading
import time
import zipfile
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.models import Finding, ScanRun, SystemHeartbeat  # noqa: E402
from core.worker_protocol import WorkerJob, is_job_ready, read_job, write_job, write_result  # noqa: E402
from orchestrator.canary import (  # noqa: E402
    CANARY_ADVISORY_ID, CANARY_FAILED_HEARTBEAT, CANARY_HEARTBEAT, CANARY_REPO_ID,
    CanaryResult, canary_advisory, record_canary_result, run_canary, write_canary_db,
)

DATABASE_URL = os.environ.get("DATABASE_URL")
pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="DATABASE_URL ayarli degil (gercek Postgres gerekir)")
GOLDEN = (Path(__file__).resolve().parents[1] / "fixtures" / "osv_scanner" / "golden_canary_output.json").read_bytes()


@pytest.fixture()
def engine():
    eng = create_engine(DATABASE_URL, future=True)
    yield eng
    eng.dispose()


@pytest.fixture(autouse=True)
def _clean(engine):
    with engine.begin() as conn:
        for t in ("finding_sources", "finding_events", "findings", "scan_runs", "system_heartbeats"):
            conn.execute(text(f"DELETE FROM {t}"))
    yield


class _Stub(threading.Thread):
    def __init__(self, d, out, exit_code=1):
        super().__init__(daemon=True)
        self.d, self.out, self.exit_code, self._s, self.seen_profiles = d, out, exit_code, threading.Event(), []

    def run(self):
        while not self._s.is_set():
            if is_job_ready(self.d):
                job = read_job(self.d)
                if job.job_kind == "osv_scan":
                    self.seen_profiles.append(job.db_profile)
                    write_result(self.d, exit_code=self.exit_code, stdout=self.out, stderr=b"")
            time.sleep(0.05)

    def stop(self):
        self._s.set()


def test_canary_advisory_is_prefix_agnostic_and_zip_is_valid(tmp_path):
    path = write_canary_db(tmp_path)
    assert path == tmp_path / "canary" / "osv-scalibr" / "npm" / "all.zip"
    with zipfile.ZipFile(path) as z:
        rec = json.loads(z.read(f"{CANARY_ADVISORY_ID}.json"))
    assert rec["id"] == CANARY_ADVISORY_ID == canary_advisory()["id"]
    assert not rec["id"].startswith(("CVE-", "GHSA-"))
    assert not (tmp_path / "osv-scalibr").exists()  # gercek DB dizinine DOKUNMAZ


def test_canary_success_does_not_pollute_production_data(engine, tmp_path):
    w = _Stub(tmp_path / "stg", GOLDEN)
    (tmp_path / "stg").mkdir()
    w.start()
    try:
        sf = sessionmaker(bind=engine, future=True, expire_on_commit=False)
        with sf() as s:
            result = run_canary(s, tmp_path / "stg", "/x", str(tmp_path / "dbs"))
            record_canary_result(s, result)
            s.commit()
    finally:
        w.stop()
    assert result.ok, (result.stage, result.detail, result.checks)
    assert result.checks == {"worker_ran": True, "advisory_matched": True, "non_cve_id_preserved": True,
                             "finding_built": True, "finding_persisted": True, "no_production_pollution": True}
    assert w.seen_profiles == ["canary"]  # GERCEK OSV DB'si degil, izole profil kullanildi
    with engine.connect() as c:
        assert c.execute(text("SELECT count(*) FROM findings")).scalar_one() == 0
        assert c.execute(text("SELECT count(*) FROM finding_events")).scalar_one() == 0
        assert c.execute(text("SELECT count(*) FROM finding_sources")).scalar_one() == 0
        assert c.execute(text("SELECT count(*) FROM scan_runs WHERE repo_id = :r"), {"r": CANARY_REPO_ID}).scalar_one() == 0
        assert c.execute(text("SELECT count(*) FROM system_heartbeats WHERE component = :c"), {"c": CANARY_HEARTBEAT}).scalar_one() == 1
        assert c.execute(text("SELECT count(*) FROM system_heartbeats WHERE component = :c"), {"c": CANARY_FAILED_HEARTBEAT}).scalar_one() == 0


def test_canary_fails_loudly_when_pipeline_produces_no_finding(engine, tmp_path):
    empty = json.dumps({"results": []}).encode()
    (tmp_path / "stg").mkdir()
    w = _Stub(tmp_path / "stg", empty, exit_code=0)
    w.start()
    try:
        sf = sessionmaker(bind=engine, future=True, expire_on_commit=False)
        with sf() as s:
            result = run_canary(s, tmp_path / "stg", "/x", str(tmp_path / "dbs"))
            record_canary_result(s, result)
            s.commit()
    finally:
        w.stop()
    assert not result.ok and result.stage == "match" and "URETMIYOR" in result.detail
    with engine.connect() as c:
        failed = c.execute(text("SELECT detail FROM system_heartbeats WHERE component = :c"), {"c": CANARY_FAILED_HEARTBEAT}).scalar_one()
        assert failed["ok"] is False and failed["stage"] == "match"
        assert c.execute(text("SELECT count(*) FROM system_heartbeats WHERE component = :c"), {"c": CANARY_HEARTBEAT}).scalar_one() == 0


def test_canary_failure_clears_after_next_success(engine):
    sf = sessionmaker(bind=engine, future=True, expire_on_commit=False)
    with sf() as s:
        record_canary_result(s, CanaryResult(False, "match", "x"))
        s.commit()
        record_canary_result(s, CanaryResult(True, "ok"))
        s.commit()
        comps = {h.component for h in s.query(SystemHeartbeat).all()}
    assert comps == {CANARY_HEARTBEAT}


def test_worker_rejects_unknown_db_profile(tmp_path):
    from worker.main import process_one_job

    write_job(tmp_path, WorkerJob(job_id="1", job_kind="osv_scan", input_filename="bom.json", db_profile="../../etc"))
    (tmp_path / "input").mkdir()
    (tmp_path / "input" / "bom.json").write_text("{}")
    process_one_job(tmp_path, "/nonexistent", "/dbs")
    meta = json.loads((tmp_path / "output" / "meta.json").read_text())
    assert meta["exit_code"] == -6
