"""A3 sunucu hatti (gercek Postgres): motor birlesimi, kaynak paket anahtari, kapanis guvenligi, S5, RHEL kapisi.

Motor ciktilari tests/fixtures/engines altindaki GERCEK tarayici ciktilarindan gelir; worker sahtedir."""

from __future__ import annotations

import datetime as dt
import json
import os
import sys
from pathlib import Path

import pytest
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

DATABASE_URL = os.environ.get("DATABASE_URL")
pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="DATABASE_URL ayarli degil (gercek Postgres gerekir)")

from core.models import (  # noqa: E402
    AdvisoryMirrorSync, CollectionJob, Host, HostFinding, HostFindingEvent, HostScan, Image, ImageFinding, RawCollection,
)
from core.worker_protocol import WorkerResult  # noqa: E402
from orchestrator.hosts import HostCfg, hosts_needing_rematch, match_host_scan, process_raw  # noqa: E402
from orchestrator.images import ImageCfg, match_image  # noqa: E402
from orchestrator.trivy_db import DbInfo  # noqa: E402

FX = Path(__file__).resolve().parents[1] / "fixtures"
NOW = dt.datetime.now(dt.timezone.utc)
FRESH = DbInfo("v-1", NOW - dt.timedelta(hours=2), NOW + dt.timedelta(hours=22), NOW)
OLD = (FX / "engines" / "backport_old.collector.txt").read_bytes()
PATCHED = (FX / "engines" / "backport_patched.collector.txt").read_bytes()
LOONEY = "CVE-2023-4911"
DOCKER_LINE = b"docker-ce\t5:26.1.3-1~debian.12~bookworm\tamd64\tdocker-ce\t5:26.1.3-1~debian.12~bookworm\tii \tDocker <d@docker.com>\n"


def _fx(label, engine):
    return (FX / "engines" / f"backport_{label}.{engine}.json").read_bytes()


def _empty_grype(distro="debian"):
    return json.dumps({"matches": [], "distro": {"name": distro, "version": "12"}, "descriptor": {}}).encode()


class Worker:
    def __init__(self, label="old", grype=None, runtime=None):
        self.out = {
            "trivy_sbom_match": WorkerResult(0, _fx(label, "trivy"), ""),
            "grype_sbom_match": WorkerResult(0, _fx(label, "grype"), "") if grype is None else grype,
            "osv_scan": runtime or WorkerResult(1, (FX / "engines" / "runtime_old.osv.json").read_bytes(), ""),
        }
        self.jobs = []

    def __call__(self, staging_dir, job, input_content=None, timeout_seconds=120):
        self.jobs.append((job.job_kind, job.input_filename, input_content))
        result = self.out[job.job_kind]
        if isinstance(result, Exception):
            raise result
        return result


@pytest.fixture()
def session():
    eng = create_engine(DATABASE_URL, future=True)
    with eng.begin() as conn:
        for t in ("host_finding_events", "host_findings", "host_scans", "raw_collections", "collection_jobs", "image_instances",
                  "hosts", "image_finding_events", "image_findings", "images"):
            conn.execute(text(f"DELETE FROM {t}"))
        conn.execute(text("DELETE FROM advisory_mirror_syncs WHERE source = 'osv-Go'"))
        conn.execute(text("DELETE FROM scan_runs WHERE run_type IN ('host_scan', 'image_scan')"))
    s = sessionmaker(bind=eng, expire_on_commit=False, future=True)()
    s.add(AdvisoryMirrorSync(source="osv-Go", succeeded=True))
    s.commit()
    yield s
    s.close()
    eng.dispose()


def _grype_root(tmp_path, built=None):
    root = tmp_path / "grype"
    (root / "v-1795000000" / "6").mkdir(parents=True, exist_ok=True)
    (root / "v-1795000000" / "6" / "vulnerability.db").write_bytes(b"x")
    (root / "v-1795000000" / "status.json").write_text(json.dumps({"built": (built or NOW).isoformat()}))
    (root / "CURRENT").write_text("v-1795000000")
    return root


def _cfg(tmp_path, **kw):
    kw.setdefault("grype_enabled", True)
    if "grype_db_root" not in kw:
        kw["grype_db_root"] = _grype_root(tmp_path)
    return HostCfg(staging_dir=tmp_path / "stg", db_root=tmp_path / "db", dry_inventory=False, jitter_seconds=0, **kw)


def _host(session, env="prod", name="web-1"):
    h = Host(hostname=name, ip="10.0.0.5", ssh_port=22, ssh_user="secscanner", credential_ref=f"{env}-web", host_key="k",
             host_key_fingerprint="SHA256:x", environment=env)
    session.add(h)
    session.commit()
    return h


def _collect(session, host, cfg, raw):
    job = CollectionJob(host_id=host.id, status="done", hostname=host.hostname, ip=host.ip, ssh_port=22, ssh_user="secscanner",
                        credential_ref=host.credential_ref, host_key=host.host_key, environment=host.environment)
    session.add(job)
    session.flush()
    row = RawCollection(job_id=job.id, outcome="ok", executed=True, payload=raw, payload_bytes=len(raw), duration_ms=1)
    session.add(row)
    session.commit()
    scan = process_raw(session, cfg, row.id)
    session.commit()
    return scan


def _scan(session, host, tmp_path, raw=OLD, worker=None, **kw):
    cfg = _cfg(tmp_path, **kw)
    scan = _collect(session, host, cfg, raw)
    status = match_host_scan(session, cfg, scan, host, FRESH, worker or Worker())
    session.commit()
    session.expire_all()
    return scan, status


def _findings(session):
    session.expire_all()
    return {(f.source_package, f.canonical_vulnerability_id): f for f in session.execute(select(HostFinding)).scalars()}


def _state(session, key=("glibc", LOONEY)):
    return _findings(session)[key].lifecycle_status


# --- birlesim + kaynak paket anahtari -----------------------------------------------------------------


def test_union_stores_one_finding_per_source_package_with_both_engines(session, tmp_path):
    h = _host(session)
    worker = Worker()
    _, status = _scan(session, h, tmp_path, worker=worker)
    assert status == "success"
    rows = _findings(session)
    assert set(rows) == {("glibc", "CVE-2010-4756"), ("glibc", "CVE-2019-9192"), ("glibc", LOONEY)}
    f = rows[("glibc", LOONEY)]
    assert f.engines == ["grype", "trivy"] and f.engine_conflict is None and f.version == "2.36-9+deb12u2"
    assert [p["name"] for p in f.binary_packages] == ["libc-bin", "libc6"]
    assert (f.fix_status, f.fix_version, f.pkg_key) == ("PATCH_AVAILABLE", "2.36-9+deb12u3", "src:debian:glibc")
    kinds = [(k, n) for k, n, _ in worker.jobs]
    assert kinds == [("trivy_sbom_match", "sbom.cdx.json"), ("grype_sbom_match", "sbom.grype.json")]
    assert b"upstream=glibc%402.36-9%2Bdeb12u2" in worker.jobs[1][2]


def test_package_upgrade_resolves_the_fixed_finding_and_keeps_the_others_as_the_same_rows(session, tmp_path):
    h = _host(session)
    _scan(session, h, tmp_path)
    before = {k: f.id for k, f in _findings(session).items()}
    _, status = _scan(session, h, tmp_path, raw=PATCHED, worker=Worker("patched"))
    after = _findings(session)
    assert status == "success" and {k: f.id for k, f in after.items()} == before
    assert after[("glibc", LOONEY)].lifecycle_status == "RESOLVED"
    still = after[("glibc", "CVE-2019-9192")]
    assert still.lifecycle_status == "OPEN" and still.version == "2.36-9+deb12u3", "surum degisti, bulgu ayni satir"


@pytest.mark.parametrize("grype,reason", [
    (WorkerResult(1, b"", "coktu"), "grype_failed"), (WorkerResult(0, b"bozuk", ""), "grype_failed"),
    (RuntimeError("zaman asimi"), "grype_failed"), (WorkerResult(0, _empty_grype(""), ""), "grype_distro_mismatch"),
    (WorkerResult(0, _empty_grype("ubuntu"), ""), "grype_distro_mismatch"),
])
def test_second_engine_failure_never_closes_anything(session, tmp_path, grype, reason):
    h = _host(session)
    _scan(session, h, tmp_path)
    sc, status = _scan(session, h, tmp_path, raw=PATCHED, worker=Worker("patched", grype=grype))
    assert status == "partial" and reason in sc.details["partial_reasons"]
    assert {f.lifecycle_status for f in _findings(session).values()} == {"OPEN"}


@pytest.mark.parametrize("mode", ["missing", "stale"])
def test_missing_or_stale_second_database_is_partial(session, tmp_path, mode):
    h = _host(session)
    _scan(session, h, tmp_path)
    root = tmp_path / "bos" if mode == "missing" else _grype_root(tmp_path, built=NOW - dt.timedelta(days=30))
    sc, status = _scan(session, h, tmp_path, raw=PATCHED, worker=Worker("patched"), grype_db_root=root)
    assert status == "partial" and f"grype_db_{mode}" in sc.details["partial_reasons"] and _state(session) == "OPEN"


def test_disabling_the_second_engine_does_not_close_its_findings(session, tmp_path):
    h = _host(session)
    _scan(session, h, tmp_path)
    _, status = _scan(session, h, tmp_path, raw=PATCHED, worker=Worker("patched"), grype_enabled=False)
    assert status == "success" and _state(session) == "OPEN", "grype'in da bildirdigi bulgu grype'siz kapanmaz"
    _scan(session, h, tmp_path, raw=PATCHED, worker=Worker("patched"))
    assert _state(session) == "RESOLVED"


def test_finding_dropped_by_one_engine_only_stays_open_and_changes_attribution(session, tmp_path):
    h = _host(session)
    _scan(session, h, tmp_path)
    _, status = _scan(session, h, tmp_path, worker=Worker(grype=WorkerResult(0, _empty_grype(), "")))
    f = _findings(session)[("glibc", LOONEY)]
    assert status == "success" and f.lifecycle_status == "OPEN" and f.engines == ["trivy"]


# --- S5 -------------------------------------------------------------------------------------------------


def _with_docker(raw=OLD, line=DOCKER_LINE):
    return raw.replace(b"[status]\n", line + b"[status]\n")


def test_runtime_packages_produce_labelled_findings_and_close_when_removed(session, tmp_path):
    h = _host(session)
    worker = Worker()
    sc, status = _scan(session, h, tmp_path, raw=_with_docker(), worker=worker)
    assert status == "success"
    docker = {k: f for k, f in _findings(session).items() if k[0] == "docker-ce"}
    assert len(docker) == 7 and {tuple(f.engines) for f in docker.values()} == {("osv-go",)}
    assert {f.fix_note for f in docker.values()} == {"upstream_mapping", "range_unbounded"}
    assert worker.jobs[-1][:2] == ("osv_scan", "runtime.cdx.json")
    _, status = _scan(session, h, tmp_path)  # docker-ce kaldirildi
    assert status == "success"
    assert {f.lifecycle_status for k, f in _findings(session).items() if k[0] == "docker-ce"} == {"RESOLVED"}


@pytest.mark.parametrize("runtime,stale,reason", [
    (WorkerResult(127, b"", "hata"), False, "runtime_match_failed"), (WorkerResult(0, b"bozuk", ""), False, "runtime_match_failed"),
    (WorkerResult(0, b'{"results": []}', ""), True, "osv_go_db_stale"),
])
def test_runtime_engine_failure_never_closes(session, tmp_path, runtime, stale, reason):
    h = _host(session)
    _scan(session, h, tmp_path, raw=_with_docker())
    if stale:
        session.execute(text("UPDATE advisory_mirror_syncs SET synced_at = now() - interval '10 days' WHERE source = 'osv-Go'"))
        session.commit()
    sc, status = _scan(session, h, tmp_path, raw=_with_docker(PATCHED), worker=Worker("patched", runtime=runtime))
    assert status == "partial" and reason in sc.details["partial_reasons"]
    assert {f.lifecycle_status for f in _findings(session).values()} == {"OPEN"}


def test_unmappable_runtime_version_protects_its_earlier_findings(session, tmp_path):
    h = _host(session)
    _scan(session, h, tmp_path, raw=_with_docker())
    odd = _with_docker(line=DOCKER_LINE.replace(b"5:26.1.3-1~debian.12~bookworm", b"5:nightly"))
    sc, status = _scan(session, h, tmp_path, raw=odd)
    assert status == "success" and sc.details["runtime_unassessed"][0]["reason"] == "version_unmappable"
    assert {f.lifecycle_status for k, f in _findings(session).items() if k[0] == "docker-ce"} == {"OPEN"}


# --- RHEL kapisi ---------------------------------------------------------------------------------------

UBI = (FX / "host_collector" / "ubi84.txt").read_bytes()


def _rhel_worker():
    report = json.dumps({"Metadata": {"OS": {"Family": "redhat", "Name": "8.4"}}, "Results": [
        {"Class": "os-pkgs", "Type": "redhat", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-2099-1", "PkgName": "bash", "InstalledVersion": "4.4", "Status": "affected"}]}]}).encode()
    worker = Worker(grype=WorkerResult(0, _empty_grype("redhat"), ""))
    worker.out["trivy_sbom_match"] = WorkerResult(0, report, "")
    return worker


def test_rhel_gate_blocks_prod_matching_and_keeps_the_inventory(session, tmp_path):
    h = _host(session)
    worker = _rhel_worker()
    sc, status = _scan(session, h, tmp_path, raw=UBI, worker=worker)
    assert status == "blocked" and worker.jobs == [] and _findings(session) == {}
    assert sc.status == "inventory" and sc.details["not_assessed"] == "RHEL_NOT_VALIDATED" and sc.sbom_gz
    assert hosts_needing_rematch(session, FRESH, 6) == []
    assert hosts_needing_rematch(session, FRESH, 6, rhel_validated=True) == [sc.id]


@pytest.mark.parametrize("env,validated", [("nonprod", False), ("prod", True)])
def test_rhel_matching_runs_in_lab_or_after_validation(session, tmp_path, env, validated):
    h = _host(session, env=env)
    _, status = _scan(session, h, tmp_path, raw=UBI, worker=_rhel_worker(), rhel_validated=validated)
    assert status == "success" and list(_findings(session)) == [("bash", "CVE-2099-1")]


# --- imaj hattinda birlesim ----------------------------------------------------------------------------


def _image(session):
    import gzip

    from core.host_collector import build_host_sbom, parse_collector_output

    snap = parse_collector_output(OLD)
    image = Image(digest="sha256:" + "a" * 64, status="ready", sbom_gz=gzip.compress(build_host_sbom(snap, snap.packages)), component_count=2)
    session.add(image)
    session.commit()
    return image


def _match_image(session, image, tmp_path, worker, **kw):
    kw.setdefault("grype_enabled", True)
    if "grype_db_root" not in kw:
        kw["grype_db_root"] = _grype_root(tmp_path)
    cfg = ImageCfg(staging_dir=tmp_path / "stg", store_dir=tmp_path / "store", db_root=tmp_path / "db", **kw)
    out = match_image(session, cfg, image, FRESH, worker)
    session.commit()
    session.expire_all()
    return out


def test_image_findings_carry_engines_and_need_both_to_close(session, tmp_path):
    image = _image(session)
    assert _match_image(session, image, tmp_path, Worker()).status == "success"
    rows = session.execute(select(ImageFinding)).scalars().all()
    assert len(rows) == 6 and {tuple(f.engines) for f in rows} == {("grype", "trivy")}
    trivy, grype = json.loads(_fx("old", "trivy")), json.loads(_fx("old", "grype"))  # ayni imaj, LOONEY artik yok
    for result in trivy["Results"]:
        result["Vulnerabilities"] = [v for v in result["Vulnerabilities"] if v["VulnerabilityID"] != LOONEY]
    grype["matches"] = [m for m in grype["matches"] if m["vulnerability"]["id"] != LOONEY]
    fixed = Worker(grype=WorkerResult(0, json.dumps(grype).encode(), ""))
    fixed.out["trivy_sbom_match"] = WorkerResult(0, json.dumps(trivy).encode(), "")
    failing = Worker(grype=WorkerResult(1, b"", "x"))
    failing.out["trivy_sbom_match"] = fixed.out["trivy_sbom_match"]
    assert _match_image(session, image, tmp_path, failing).status == "partial"
    assert session.execute(select(func.count()).select_from(ImageFinding).where(ImageFinding.lifecycle_status != "OPEN")).scalar_one() == 0
    assert _match_image(session, image, tmp_path, fixed).status == "success"
    closed = session.execute(select(ImageFinding.canonical_vulnerability_id).where(ImageFinding.lifecycle_status == "RESOLVED")).scalars().all()
    assert closed == [LOONEY, LOONEY]


def test_grype_only_finding_is_added_with_the_inventory_package_identity(session, tmp_path):
    image = _image(session)
    extra = json.loads(_fx("old", "grype"))
    only = json.loads(json.dumps(extra["matches"][0]))
    only["vulnerability"]["id"], only["relatedVulnerabilities"] = "CVE-2099-7777", []
    extra["matches"].append(only)
    _match_image(session, image, tmp_path, Worker(grype=WorkerResult(0, json.dumps(extra).encode(), "")))
    row = session.execute(select(ImageFinding).where(ImageFinding.canonical_vulnerability_id == "CVE-2099-7777")).scalar_one()
    peer = session.execute(select(ImageFinding).where(
        ImageFinding.package_name == row.package_name, ImageFinding.canonical_vulnerability_id == LOONEY)).scalar_one()
    assert row.engines == ["grype"] and row.pkg_key == peer.pkg_key and row.version == peer.version


def test_same_vulnerability_under_another_id_updates_the_same_row(session, tmp_path):
    """Motor degisiminde kimlik GHSA <-> CVE gelebilir: 'kapandi + yeni' gorunmemeli."""
    from adapters.trivy_image import ParsedVuln
    from core.image_model import ingest_image_findings

    def vuln(vuln_id, aliases, engine):
        return ParsedVuln("os-pkgs", "debian", "a", "1", "pkg:deb/debian/a@1", "pkg:deb/debian/a@1", vuln_id, aliases, None, None,
                          None, None, None, "affected", None, engines=(engine,))

    digest = "sha256:" + "c" * 64
    ingest_image_findings(session, digest, 1, True, [vuln("GHSA-aaaa-bbbb-cccc", ["CVE-2099-5"], "grype")], True,
                          engines_ok={"trivy", "grype"})
    session.commit()
    stats, _ = ingest_image_findings(
        session, digest, 2, True, [vuln("CVE-2099-5", ["GHSA-aaaa-bbbb-cccc"], "trivy")], False, engines_ok={"trivy", "grype"})
    session.commit()
    row = session.execute(select(ImageFinding)).scalar_one()
    assert (stats.created, stats.resolved) == (0, 0) and row.canonical_vulnerability_id == "GHSA-aaaa-bbbb-cccc"
    assert row.engines == ["trivy"] and "CVE-2099-5" in row.aliases and row.lifecycle_status == "OPEN"


# --- panel -------------------------------------------------------------------------------------------


def _client(session):
    from fastapi.testclient import TestClient

    from core.auth import hash_password
    from core.models import User

    session.execute(text("DELETE FROM sessions"))
    session.execute(text("DELETE FROM users WHERE username = 'a3user'"))
    session.add(User(username="a3user", password_hash=hash_password("Sifre-123456!"), role="viewer", is_active=True))
    session.commit()
    from app.main import app

    client = TestClient(app, base_url="https://testserver")
    client.__enter__()
    page = client.get("/login")
    token = page.text.split('name="csrf_token" value="')[1].split('"')[0]
    assert client.post("/login", data={"username": "a3user", "password": "Sifre-123456!", "csrf_token": token},
                       follow_redirects=False).status_code == 303
    return client


def test_pages_show_engines_source_packages_runtime_and_rhel_gate(session, tmp_path):
    h = _host(session, name="web-deb")
    containerd = DOCKER_LINE.replace(b"5:26.1.3-1~debian.12~bookworm", b"1.7.13-1").replace(b"docker-ce", b"containerd.io")
    _scan(session, h, tmp_path, raw=_with_docker(line=DOCKER_LINE + containerd))
    rhel = _host(session, name="rhel-prod")
    _scan(session, rhel, tmp_path, raw=UBI, worker=_rhel_worker())
    finding = _findings(session)[("glibc", LOONEY)]
    client = _client(session)
    get = lambda p: client.get(p).text  # noqa: E731
    detail = get(f"/infra/host-findings/{finding.id}")
    assert "glibc" in detail and "libc-bin" in detail and "Trivy + Grype" in detail
    # Motor rozetleri (osv-go "üst sürüm eşlemesi", range_unbounded "üst sınır yok")
    # listelerde artik gosterilmiyor (kullanici geri bildirimi: "Motor" sutunu
    # gereksiz) -- yalniz bulgunun kendi detay sayfasinda. Sade liste (2026-12-06) kaynak paketin
    # kac ikili pakete karsilik geldigini de gostermez; o bilgi detaydaki "Etkilenen kurulu paketler"de.
    by_key = _findings(session)
    osv_finding = next(f for f in by_key.values() if f.engines and "osv-go" in f.engines)
    range_finding = next(f for f in by_key.values() if f.fix_note == "range_unbounded")
    assert "üst sürüm eşlemesi" in get(f"/infra/host-findings/{osv_finding.id}")
    assert "üst sınır yok: doğrulayın" in get(f"/infra/host-findings/{range_finding.id}")
    listing = get("/infra/host-findings?show=all")
    assert "(2 paket)" not in listing and "glibc" in listing
    server = get(f"/infra/servers/{h.id}")
    assert "Container runtime paketleri" in server and "embedded_version_unknown" in server
    assert "RHEL_NOT_VALIDATED" in get(f"/infra/servers/{rhel.id}")
    coverage = get("/coverage")
    assert "RHEL_NOT_VALIDATED" in coverage and "rhel-prod" in coverage and "embedded_version_unknown" in coverage
    assert "web-deb" in get("/blast-radius?q=libc-bin"), "ikili paket adiyla da bulunur"
