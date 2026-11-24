"""V3-3: executor (due/retry/kill-switch/audit) + orchestrator host hatti (sanity gate S6, zehirli cikti, kernel/3. parti,
ESM, yeniden esleme). Gercek Postgres; sahte SSH + sahte worker. Gercek sshd/Trivy E2E: VERIFIED_FACTS V3-3."""

from __future__ import annotations

import base64
import datetime as dt
import gzip
import json
import os
import struct
import sys
from pathlib import Path

import pytest
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

DATABASE_URL = os.environ.get("DATABASE_URL")
pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="DATABASE_URL ayarli degil (gercek Postgres gerekir)")

if DATABASE_URL:
    from core import db as core_db
    from core.config import Settings
    from core.models import AuditLog, Host, HostFinding, HostFindingEvent, HostScan, ScanRun, SystemHeartbeat
    from core.settings_store import HOST_KILL_SWITCH_KEY, set_setting
    from core.worker_protocol import WorkerResult
    from executor import main as exm
    from executor.ssh import CollectResult
    from orchestrator.hosts import HostCfg, hosts_needing_rematch, match_host_scan, process_collected, purge_old_inventories, run_host_cycle
    from orchestrator.trivy_db import DbInfo

FX = Path(__file__).resolve().parents[1] / "fixtures"
UBU = (FX / "host_collector" / "ubuntu2004.txt").read_bytes()
UBI = (FX / "host_collector" / "ubi84.txt").read_bytes()
REPORT = (FX / "trivy_image" / "debian10_sbom_report_trimmed.json").read_bytes()
NOW = dt.datetime.now(dt.timezone.utc)
FRESH = DbInfo("v-1", NOW - dt.timedelta(hours=2), NOW + dt.timedelta(hours=22), NOW)
STALE = DbInfo("v-0", NOW - dt.timedelta(days=10), None, None)


def _key():
    name = b"ssh-ed25519"
    blob = struct.pack(">I", len(name)) + name + struct.pack(">I", 32) + b"x" * 32
    return "ssh-ed25519 " + base64.b64encode(blob).decode()


def _report(os_family="ubuntu", os_name="20.04", vulns=None, results=True):
    doc = {"Metadata": {"OS": {"Family": os_family, "Name": os_name, "EOSL": True}}}
    doc["Results"] = [{"Class": "os-pkgs", "Type": os_family, "Vulnerabilities": vulns or []}] if results else None
    return json.dumps(doc).encode()


def _vuln(i, pkg="openssl", ver="1.1.1f-1ubuntu2", status="fixed", fixed="1.1.1f-1ubuntu2.20", score=7.5):
    return {"VulnerabilityID": f"CVE-2099-{i:04d}", "PkgName": pkg, "InstalledVersion": ver, "FixedVersion": fixed, "Status": status,
            "Severity": "HIGH", "PkgIdentifier": {"PURL": f"pkg:deb/ubuntu/{pkg}@{ver}"}, "CVSS": {"nvd": {"V3Score": score}}}


@pytest.fixture(autouse=True)
def _db(tmp_path):
    core_db.init_engine(DATABASE_URL)
    eng = create_engine(DATABASE_URL, future=True)
    with eng.begin() as conn:
        for t in ("host_finding_events", "host_findings", "host_scans", "hosts", "audit_log", "system_heartbeats", "settings"):
            conn.execute(text(f"DELETE FROM {t}"))
        conn.execute(text("DELETE FROM scan_runs WHERE run_type = 'host_scan'"))
    eng.dispose()
    yield


@pytest.fixture()
def session():
    eng = create_engine(DATABASE_URL, future=True)
    s = sessionmaker(bind=eng, expire_on_commit=False, future=True)()
    yield s
    s.close()
    eng.dispose()


def _host(session, name="web-1", env="prod", **kw):
    h = Host(hostname=name, ip="10.0.0.5", ssh_port=22, ssh_user="scanner", credential_ref=f"{env}-web", host_key=_key(),
             host_key_fingerprint="SHA256:x", environment=env, **kw)
    session.add(h)
    session.commit()
    return h


def _cfg(tmp_path, **kw):
    return HostCfg(staging_dir=tmp_path / "stg", db_root=tmp_path / "db", **kw)


class FakeWorker:
    def __init__(self, out=None):
        self.out = out or WorkerResult(0, _report(vulns=[_vuln(i) for i in range(3)]), "")
        self.calls = 0
        self.last_sbom = b""

    def __call__(self, staging_dir, job, input_content=None, timeout_seconds=120):
        self.calls += 1
        self.last_sbom = input_content or b""
        if isinstance(self.out, Exception):
            raise self.out
        return self.out


def _collect_scan(session, host, raw=UBU):
    sc = HostScan(host_id=host.id, status="collected", raw_output=raw.decode("utf-8", errors="replace"), raw_bytes=len(raw))
    session.add(sc)
    session.commit()
    return sc


def _scan(session, host, tmp_path, raw=UBU, worker=None, db=FRESH):
    sc = _collect_scan(session, host, raw)
    outcome = process_collected(session, sc, host)
    status = "parse_failed"
    if outcome == "parsed":
        status = match_host_scan(session, _cfg(tmp_path), sc, host, db, worker or FakeWorker())
    session.commit()
    return sc, status


def _states(session, host):
    return [f.lifecycle_status for f in session.execute(select(HostFinding).where(HostFinding.host_id == host.id)).scalars()]


# --- executor ------------------------------------------------------------------------------------

def _settings(**kw):
    return Settings(database_url=DATABASE_URL, host_scan_enabled=True, executor_retry_delay_seconds=0, **kw)


def test_due_logic_respects_frequency_and_backoff(session):
    h_new = _host(session, "new")
    h_ok_fresh = _host(session, "okfresh", last_collect_at=NOW - dt.timedelta(hours=1), last_collect_status="ok")
    h_ok_old = _host(session, "okold", last_collect_at=NOW - dt.timedelta(hours=25), last_collect_status="ok")
    h_tr_recent = _host(session, "trecent", last_collect_at=NOW - dt.timedelta(minutes=30), last_collect_status="failed", last_collect_error="timeout")
    h_tr_old = _host(session, "told", last_collect_at=NOW - dt.timedelta(minutes=90), last_collect_status="failed", last_collect_error="connect_failed")
    h_perm_recent = _host(session, "permrecent", last_collect_at=NOW - dt.timedelta(hours=5), last_collect_status="failed", last_collect_error="host_key_mismatch")
    h_perm_old = _host(session, "permold", last_collect_at=NOW - dt.timedelta(hours=25), last_collect_status="failed", last_collect_error="auth_failed")
    h_disabled = _host(session, "disabled", enabled=False)
    due = set(exm.due_host_ids(session, 50))
    assert due == {h_new.id, h_ok_old.id, h_tr_old.id, h_perm_old.id}
    assert not ({h_ok_fresh.id, h_tr_recent.id, h_perm_recent.id, h_disabled.id} & due)


def test_collect_one_success_stores_raw_output_and_audits_start_and_result(session):
    h = _host(session)
    out = exm.collect_one(h.id, _settings(), lambda t, k, to: CollectResult(True, stdout=UBU))
    assert out == "ok"
    session.expire_all()
    sc = session.execute(select(HostScan).where(HostScan.host_id == h.id)).scalar_one()
    assert sc.status == "collected" and sc.raw_bytes == len(UBU) and sc.raw_output.startswith("SCANNER-COLLECT 1")
    assert session.get(Host, h.id).last_collect_status == "ok"
    audit = [(a.action, a.actor_username, (a.detail or {}).get("result")) for a in session.execute(select(AuditLog).order_by(AuditLog.id)).scalars()]
    assert audit == [("host_ssh_collect_start", "executor", None), ("host_ssh_collect_result", "executor", "ok")]


def test_transient_failure_retries_once_permanent_does_not(session):
    h1, h2 = _host(session, "t1"), _host(session, "p1")
    calls = {"t": 0, "p": 0}

    def transient(t, k, to):
        calls["t"] += 1
        return CollectResult(False, error="connect_failed")

    def permanent(t, k, to):
        calls["p"] += 1
        return CollectResult(False, error="host_key_mismatch")

    sleeps = []
    assert exm.collect_one(h1.id, _settings(), transient, sleeps.append) == "connect_failed" and calls["t"] == 2 and len(sleeps) == 1
    assert exm.collect_one(h2.id, _settings(), permanent, sleeps.append) == "host_key_mismatch" and calls["p"] == 1 and len(sleeps) == 1
    session.expire_all()
    assert session.get(Host, h2.id).last_collect_error == "host_key_mismatch"
    assert session.execute(select(HostScan.status).where(HostScan.host_id == h2.id)).scalar_one() == "collect_failed"


def test_kill_switch_stops_everything_including_mid_flight(session):
    h = _host(session)
    set_setting(session, HOST_KILL_SWITCH_KEY, {"stopped": True, "by": "admin"})
    session.commit()
    assert exm.run_cycle(_settings(), lambda *a: pytest.fail("SSH kurulmamali")) == {"stopped": True}
    assert exm.collect_one(h.id, _settings(), lambda *a: pytest.fail("SSH kurulmamali")) == "skipped"
    assert session.execute(select(func.count()).select_from(AuditLog)).scalar_one() == 0
    # baglanti SIRASINDA acilirsa gecici hatadan sonra yeniden DENEME yapilmaz
    set_setting(session, HOST_KILL_SWITCH_KEY, {"stopped": False})
    session.commit()
    n = {"c": 0}

    def flip(t, k, to):
        n["c"] += 1
        with core_db.session_scope() as s:
            set_setting(s, HOST_KILL_SWITCH_KEY, {"stopped": True})
        return CollectResult(False, error="timeout")

    assert exm.collect_one(h.id, _settings(), flip, lambda s: None) == "skipped" and n["c"] == 1


def test_feature_disabled_means_no_cycle(session):
    _host(session)
    cfg = Settings(database_url=DATABASE_URL, host_scan_enabled=False)
    assert exm.run_cycle(cfg, lambda *a: pytest.fail("kapaliyken calismamali")) == {"stopped": True}


def test_cycle_respects_concurrency_limit_and_writes_heartbeat(session):
    import threading

    for i in range(6):
        _host(session, f"h{i}")
    active, peak, lock = [0], [0], threading.Lock()

    def slow(t, k, to):
        with lock:
            active[0] += 1
            peak[0] = max(peak[0], active[0])
        import time

        time.sleep(0.15)
        with lock:
            active[0] -= 1
        return CollectResult(True, stdout=UBU)

    res = exm.run_cycle(_settings(executor_max_concurrency=2), slow)
    assert len(res["collected"]) == 6 and peak[0] <= 2
    assert session.get(SystemHeartbeat, "executor") is not None


def test_collect_never_stores_oversized_or_credentials(session):
    h = _host(session)
    exm.collect_one(h.id, _settings(), lambda t, k, to: CollectResult(False, error="auth_failed", detail="Permission denied (publickey)"))
    session.expire_all()
    sc = session.execute(select(HostScan)).scalar_one()
    assert sc.raw_output is None and "PRIVATE" not in json.dumps(sc.details or {})


# --- orchestrator hatti: bulgu uretimi + lifecycle --------------------------------------------------

def test_scan_creates_host_findings_with_os_eol_and_clears_raw(session, tmp_path):
    h = _host(session)
    sc, status = _scan(session, h, tmp_path)
    assert status == "success" and _states(session, h) == ["OPEN"] * 3
    session.refresh(h)
    assert (h.os_id, h.os_version_id) == ("ubuntu", "20.04") and h.eosl is True and h.last_success_scan_at is not None
    assert sc.raw_output is None and sc.sbom_gz and sc.package_count > 50 and sc.status == "success"
    run = session.execute(select(ScanRun).where(ScanRun.run_type == "host_scan")).scalar_one()
    assert run.repo_id is None and run.details["host_id"] == h.id
    assert all(f.baseline for f in session.execute(select(HostFinding)).scalars())


def test_same_cve_on_two_hosts_are_separate_findings(session, tmp_path):
    h1, h2 = _host(session, "a"), _host(session, "b")
    _scan(session, h1, tmp_path)
    _scan(session, h2, tmp_path)
    assert session.execute(select(func.count()).select_from(HostFinding)).scalar_one() == 6


@pytest.mark.parametrize(
    "bad_raw,reason",
    [
        (b"", "bad_header"), (b"garbage", "bad_header"), (UBU[:-6], "truncated_no_end"), (UBU + b"x\n", "data_after_end"),
        (UBU.replace(b"ID=ubuntu", b"ID=Bad Id"), "os_not_detected"), (b"\xff\xfe" + UBU, "bad_header"),  # DB metin sutunu: gecersiz bayt U+FFFD olur
    ],
)
def test_poisoned_collector_output_never_resolves_findings(session, tmp_path, bad_raw, reason):
    h = _host(session)
    _scan(session, h, tmp_path)
    sc, status = _scan(session, h, tmp_path, raw=bad_raw, worker=FakeWorker(WorkerResult(0, _report(), "")))
    assert status == "parse_failed" and sc.status == "failed" and reason in sc.error
    assert _states(session, h) == ["OPEN"] * 3, "bozuk toplayici ciktisi hicbir bulguyu kapatmamali"
    assert sc.raw_output is None


def test_unsupported_os_is_not_assessed_and_changes_nothing(session, tmp_path):
    h = _host(session)
    raw = UBU.replace(b"ID=ubuntu", b"ID=arch").replace(b"ID_LIKE=debian", b"ID_LIKE=x")
    sc, status = _scan(session, h, tmp_path, raw=raw)
    assert status == "parse_failed" and sc.error == "os_unsupported" and sc.details["os_id"] == "arch"
    assert _states(session, h) == []


@pytest.mark.parametrize(
    "worker_out,expected",
    [
        (WorkerResult(1, b"", "boom"), "failed"), (WorkerResult(0, b"", ""), "failed"), (WorkerResult(0, b"junk", ""), "failed"),
        (WorkerResult(0, b"[]", ""), "failed"), (RuntimeError("timeout"), "failed"),
        (WorkerResult(0, _report(results=False), ""), "partial"),  # bos sonuc + dolu envanter
        (WorkerResult(0, _report(os_family="debian", os_name="12"), ""), "partial"),  # OS ailesi uyusmuyor
    ],
)
def test_bad_match_output_never_resolves(session, tmp_path, worker_out, expected):
    h = _host(session)
    _scan(session, h, tmp_path)
    sc, status = _scan(session, h, tmp_path, worker=FakeWorker(worker_out))
    assert status == expected and _states(session, h) == ["OPEN"] * 3


def test_stale_db_is_partial_never_resolves_but_records_new(session, tmp_path):
    h = _host(session)
    _scan(session, h, tmp_path)
    w = FakeWorker(WorkerResult(0, _report(vulns=[_vuln(i) for i in range(4)]), ""))  # 1 yeni
    sc, status = _scan(session, h, tmp_path, worker=w, db=STALE)
    assert status == "partial" and "trivy_db_stale" in sc.details["partial_reasons"] and len(_states(session, h)) == 4
    w.out = WorkerResult(0, _report(vulns=[]), "")
    _scan(session, h, tmp_path, worker=w, db=STALE)
    assert _states(session, h) == ["OPEN"] * 4


def test_package_count_collapse_is_partial_and_keeps_findings(session, tmp_path):
    h = _host(session)
    _scan(session, h, tmp_path)
    lines = UBU.decode().split("\n")
    head = lines[: lines.index("[packages-dpkg]") + 1]
    pk = [l for l in lines if l.count("\t") >= 6][:10]  # 100 -> 10 paket
    shrunk = "\n".join(head + pk + ["[end]"]).encode() + b"\n"
    w = FakeWorker(WorkerResult(0, _report(vulns=[]), ""))
    sc, status = _scan(session, h, tmp_path, raw=shrunk, worker=w)
    assert status == "partial" and "package_count_out_of_range" in sc.details["partial_reasons"]
    assert _states(session, h) == ["OPEN"] * 3
    # sonraki normal tarama (onceki 10 paketle KIYASLANIR ama oran disi) -- kendi kendine duzelir mi:
    _scan(session, h, tmp_path, worker=w)
    # 10 -> 100 = 10x: yine partial; ucuncu tarama oran icinde -> basarili ve gercekten temiz sonuc kapatir
    sc3, status3 = _scan(session, h, tmp_path, worker=w)
    assert status3 == "success" and _states(session, h) == ["RESOLVED"] * 3


def test_os_family_change_is_partial(session, tmp_path):
    h = _host(session)
    _scan(session, h, tmp_path)
    sc, status = _scan(session, h, tmp_path, raw=UBI, worker=FakeWorker(WorkerResult(0, _report(os_family="redhat", os_name="8.4"), "")))
    assert status == "partial" and "os_family_changed" in sc.details["partial_reasons"]
    assert _states(session, h) == ["OPEN"] * 3
    session.refresh(h)
    assert h.os_id == "rhel"  # kayit yeni OS'u gosterir; ama bulgular kapanmadi


def test_genuine_clean_scan_resolves_then_reopens(session, tmp_path):
    h = _host(session)
    _scan(session, h, tmp_path)
    clean = FakeWorker(WorkerResult(0, _report(vulns=[]), ""))
    _, status = _scan(session, h, tmp_path, worker=clean)
    assert status == "success" and _states(session, h) == ["RESOLVED"] * 3
    _scan(session, h, tmp_path)
    assert _states(session, h) == ["REOPENED"] * 3


def test_third_party_packages_are_excluded_and_listed_not_assessed(session, tmp_path):
    h = _host(session)
    extra = b"docker-ce\t5:26.1.3-1~ubuntu.20.04~focal\tamd64\tdocker-ce\t5:26.1.3-1~ubuntu.20.04~focal\tii \tDocker <d@docker.com>\n"
    raw = UBU.replace(b"[end]\n", extra + b"[end]\n")
    w = FakeWorker()
    sc, _ = _scan(session, h, tmp_path, raw=raw, worker=w)
    assert sc.third_party_count == 1 and sc.third_party_packages[0]["name"] == "docker-ce"
    assert b"docker-ce" not in gzip.decompress(sc.sbom_gz) and b"docker-ce" not in w.last_sbom


def test_old_kernels_are_ignored_in_sbom(session, tmp_path):
    h = _host(session)
    base = UBU.replace(b"[end]\n", b"")
    k = (b"linux-image-5.4.0-100-generic\t5.4.0-100.113\tamd64\tlinux\t5.4.0-100.113\tii \tUbuntu Kernel Team <kernel@lists.ubuntu.com>\n"
         b"linux-image-5.4.0-200-generic\t5.4.0-200.220\tamd64\tlinux\t5.4.0-200.220\tii \tUbuntu Kernel Team <kernel@lists.ubuntu.com>\n")
    raw = base.replace(b"6.18.58.1-microsoft-standard-WSL2", b"5.4.0-200-generic") + k + b"[end]\n"
    sc, _ = _scan(session, h, tmp_path, raw=raw)
    sbom = gzip.decompress(sc.sbom_gz)
    assert sc.ignored_kernel_count == 1 and b"5.4.0-100-generic" not in sbom and b"5.4.0-200-generic" in sbom


def test_ubuntu_esm_only_fix_is_not_shown_as_patch_available(session, tmp_path):
    h = _host(session)
    w = FakeWorker(WorkerResult(0, _report(vulns=[_vuln(1, fixed="1.1.1f-1ubuntu2.20+esm1"), _vuln(2, pkg="zlib1g")]), ""))
    _scan(session, h, tmp_path, worker=w)
    f = {x.package_name: x for x in session.execute(select(HostFinding)).scalars()}
    assert (f["openssl"].fix_status, f["openssl"].fix_note, f["openssl"].fix_version) == ("NO_FIX_YET", "fix_requires_esm", None)
    assert (f["zlib1g"].fix_status, f["zlib1g"].fix_note) == ("PATCH_AVAILABLE", None)


def test_rhel_statuses_map_without_esm_rule(session, tmp_path):
    h = _host(session, "rh", env="nonprod")
    rep = json.dumps({"Metadata": {"OS": {"Family": "redhat", "Name": "8.4"}}, "Results": [{"Class": "os-pkgs", "Type": "redhat", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-2099-1", "PkgName": "bash", "InstalledVersion": "4.4", "Status": "affected", "PkgIdentifier": {"PURL": "pkg:rpm/redhat/bash@4.4"}},
        {"VulnerabilityID": "CVE-2099-2", "PkgName": "bash", "InstalledVersion": "4.4", "Status": "will_not_fix", "PkgIdentifier": {"PURL": "pkg:rpm/redhat/bash@4.4"}},
        {"VulnerabilityID": "CVE-2099-3", "PkgName": "bash", "InstalledVersion": "4.4", "Status": "fixed", "FixedVersion": "4.5", "PkgIdentifier": {"PURL": "pkg:rpm/redhat/bash@4.4"}}]}]}).encode()
    _scan(session, h, tmp_path, raw=UBI, worker=FakeWorker(WorkerResult(0, rep, "")))
    got = {f.canonical_vulnerability_id: f.fix_status for f in session.execute(select(HostFinding)).scalars()}
    assert got == {"CVE-2099-1": "NO_FIX_YET", "CVE-2099-2": "WONT_FIX", "CVE-2099-3": "PATCH_AVAILABLE"}


# --- yeniden esleme (SSH'siz), temizlik, dongu -----------------------------------------------------------

def test_rematch_uses_stored_inventory_without_ssh_when_db_changes(session, tmp_path):
    h = _host(session)
    sc, _ = _scan(session, h, tmp_path)
    assert hosts_needing_rematch(session, FRESH, 6) == []
    newer = DbInfo("v-2", NOW, None, None)
    assert hosts_needing_rematch(session, newer, 6) == [sc.id]
    w = FakeWorker(WorkerResult(0, _report(vulns=[_vuln(i) for i in range(5)]), ""))
    session.refresh(sc)
    assert match_host_scan(session, _cfg(tmp_path), sc, h, newer, w) == "success"
    session.commit()
    assert len(_states(session, h)) == 5 and w.last_sbom  # yeni advisory: baglanmadan 2 yeni bulgu
    new_ones = session.execute(select(HostFinding).where(HostFinding.baseline.is_(False))).scalars().all()
    assert len(new_ones) == 2


def test_purge_keeps_only_latest_inventories(session, tmp_path):
    h = _host(session)
    for _ in range(5):
        _scan(session, h, tmp_path)
    assert purge_old_inventories(session, keep=3) == 2
    session.commit()
    with_sbom = session.execute(select(func.count()).select_from(HostScan).where(HostScan.sbom_gz.is_not(None))).scalar_one()
    assert with_sbom == 3


def test_run_host_cycle_end_to_end_with_fake_worker(session, tmp_path):
    db_root = tmp_path / "db"
    (db_root / "v-123456789" / "db").mkdir(parents=True)
    (db_root / "v-123456789" / "db" / "trivy.db").write_bytes(b"x")
    (db_root / "v-123456789" / "db" / "metadata.json").write_text(json.dumps({"Version": 2, "UpdatedAt": NOW.isoformat().replace("+00:00", "Z")}))
    (db_root / "CURRENT").write_text("v-123456789")
    h = _host(session)
    _collect_scan(session, h)
    summary = run_host_cycle(_cfg(tmp_path), FakeWorker())
    assert summary["parsed"] == 1 and summary["match"]["success"] == 1
    assert len(_states(session, h)) == 3
    again = run_host_cycle(_cfg(tmp_path), FakeWorker())
    assert again["parsed"] == 0 and again["match"] == {"success": 0, "partial": 0, "failed": 0}


def test_run_host_cycle_without_trivy_db_parses_but_matches_nothing(session, tmp_path):
    h = _host(session)
    _collect_scan(session, h)
    summary = run_host_cycle(_cfg(tmp_path), FakeWorker())
    assert summary["parsed"] == 1 and summary["match_skipped"] == "trivy_db_missing" and _states(session, h) == []
