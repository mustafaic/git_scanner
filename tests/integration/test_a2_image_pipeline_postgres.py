"""A2: sunucuda calisan imajlar <-> imaj taramasi. Dedup + fan-out, platform digest anahtari,
IMAGE_NOT_RUNNING kapanisi ve yanlis kapanisa karsi korumalar (gercek Postgres, sahte registry/worker).

Kabul: envanter basarisiz/guvenilmez, kaynak belirsiz ya da registry hatali iken HICBIR bulgu kapanmaz."""

from __future__ import annotations

import datetime as dt
import gzip
import json
import os
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.host_collector import HostSnapshot, RunningContainer  # noqa: E402
from core.image_usage import digests_in_use, held_digests  # noqa: E402
from core.models import Host, Image, ImageFinding, ImageFindingEvent, ImageInstance, RepoImageRef  # noqa: E402
from core.worker_protocol import WorkerResult  # noqa: E402
from orchestrator import registry as registry_mod  # noqa: E402
from orchestrator.host_images import check_origins, update_instances  # noqa: E402
from orchestrator.images import (  # noqa: E402
    ImageCfg, acquire_image, acquisition_targets, images_needing_match, match_image, reconcile, resolve_refs,
)
from orchestrator.registry import ManifestInfo, RegistryError, _classify_stderr  # noqa: E402
from orchestrator.trivy_db import DbInfo  # noqa: E402

DATABASE_URL = os.environ.get("DATABASE_URL")
pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="DATABASE_URL ayarli degil (gercek Postgres gerekir)")

REG = "registry.corp.example:5000"
INDEX, OLD, NEW, OLD_CFG, NEW_CFG, OLD_INDEX = ("sha256:" + c * 64 for c in "123456")
NOW = dt.datetime.now(dt.timezone.utc)
FRESH = DbInfo("v-1", NOW - dt.timedelta(hours=2), NOW + dt.timedelta(hours=22), NOW)
SBOM = json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": [
    {"type": "library", "name": "openssl", "version": "1", "purl": "pkg:deb/debian/openssl@1"}]}).encode()


def _report(*vulns):
    return json.dumps({"Metadata": {"OS": {"Family": "debian", "Name": "12"}}, "Results": [
        {"Class": "os-pkgs", "Type": "debian", "Vulnerabilities": [
            {"VulnerabilityID": v, "PkgName": "openssl", "InstalledVersion": "1", "Status": "affected", "Severity": "HIGH",
             "PkgIdentifier": {"PURL": "pkg:deb/debian/openssl@1"}} for v in vulns]}]}).encode()


class Worker:
    def __init__(self, report=None):
        self.report = report or _report("CVE-2099-1000")
        self.calls = []

    def __call__(self, staging_dir, job, input_content=None, timeout_seconds=120):
        self.calls.append(job.job_kind)
        return WorkerResult(0, SBOM if job.job_kind == "trivy_image_sbom" else self.report, "")


class Registry:
    """Manifest gorunumu: digest -> (platform_digest, config_digest). Cagrilar kaydedilir."""

    def __init__(self):
        self.manifests = {OLD: ("", OLD_CFG), NEW: ("", NEW_CFG), INDEX: (OLD, OLD_CFG), OLD_INDEX: (OLD, OLD_CFG)}
        self.tags = {}
        self.errors = {}  # (repo, digest) veya digest -> RegistryError
        self.pulls, self.limit_calls = [], []

    def resolve_digest(self, name, allowlist, docker_config_dir=None):
        value = self.tags.get(name, INDEX)
        if isinstance(value, Exception):
            raise value
        return value

    def check_image_limits(self, repo, digest, allowlist, platform, max_bytes, max_layers, docker_config_dir=None):
        self.limit_calls.append((repo, digest, platform))
        error = self.errors.get((repo, digest)) or self.errors.get(digest)
        if error:
            raise error
        if digest not in self.manifests:
            raise RegistryError(registry_mod.ERR_NOT_FOUND, "yok")
        platform_digest, config = self.manifests[digest]
        return ManifestInfo(2, 2048, platform_digest, config)

    def pull_oci_layout(self, repo, digest, dest, allowlist, platform, docker_config_dir=None, timeout=900):
        self.pulls.append((repo, digest, platform))
        dest.mkdir(parents=True)
        (dest / "index.json").write_text("{}")


@pytest.fixture()
def engine():
    eng = create_engine(DATABASE_URL, future=True)
    yield eng
    eng.dispose()


@pytest.fixture(autouse=True)
def _clean(engine):
    with engine.begin() as conn:
        for t in ("image_finding_events", "image_findings", "images", "repo_image_refs", "image_instances", "host_scans",
                  "raw_collections", "collection_jobs", "hosts", "repositories", "jobs"):
            conn.execute(text(f"DELETE FROM {t}"))
        conn.execute(text("DELETE FROM scan_runs WHERE run_type = 'image_scan'"))
    yield


@pytest.fixture()
def session(engine):
    s = sessionmaker(bind=engine, expire_on_commit=False, future=True)()
    yield s
    s.close()


@pytest.fixture()
def cfg(tmp_path):
    return ImageCfg(staging_dir=tmp_path / "stg", store_dir=tmp_path / "store", db_root=tmp_path / "db", min_free_bytes=1,
                    allowlist=[REG], include_host_images=True)


def _host(session, name="web-1"):
    h = Host(hostname=name, ip="10.0.0.5", ssh_port=22, ssh_user="secscanner", credential_ref="prod-web", host_key="k",
             host_key_fingerprint="SHA256:x", environment="prod")
    session.add(h)
    session.commit()
    return h


def _c(name="web", digest=OLD, image_id=OLD_CFG, repo_digests="auto", hint=None):
    rds = [f"{REG}/team/web@{digest}"] if repo_digests == "auto" else repo_digests
    return RunningContainer(name=name, image_ref=f"{REG}/team/web:1", image_id=image_id, digest_hint=hint,
                            repo_digests=rds, os="linux", arch="amd64")


def _new(name="web"):
    return _c(name, NEW, NEW_CFG)


def _deploy(session, reg, host, containers, status="ok", trusted=True, verify=True):
    snap = HostSnapshot("debian", "12", "", "6.1", "dpkg", collector_version=2, runtime="docker", image_status=status,
                        containers=list(containers))
    update_instances(session, host, snap, trusted, dt.datetime.now(dt.timezone.utc))
    session.commit()
    if verify:
        check_origins(session, [REG], 100, None, reg)
        session.commit()


def _scan(session, cfg, reg, worker=None):
    """Bir imaj dongusu (edinim + eslestirme + reconcile)."""
    worker = worker or Worker()
    outcomes = {}
    for digest in acquisition_targets(session, cfg):
        outcomes[digest] = acquire_image(session, cfg, digest, reg, worker)
        session.commit()
    for img in images_needing_match(session, FRESH):
        if img.sbom_gz is not None:
            match_image(session, cfg, img, FRESH, worker)
            session.commit()
    summary = reconcile(session, cfg)
    session.commit()
    session.expire_all()
    return outcomes, summary, worker


def _findings(session, digest):
    session.expire_all()
    return [(f.lifecycle_status, f.resolved_reason) for f in session.execute(
        select(ImageFinding).where(ImageFinding.image_digest == digest)).scalars()]


OPEN = [("OPEN", None)]
NOT_RUNNING = [("RESOLVED", "IMAGE_NOT_RUNNING")]


# --- dedup + fan-out ---------------------------------------------------------------------------------


def test_same_digest_on_three_hosts_and_a_repo_is_pulled_and_scanned_once(session, cfg):
    reg = Registry()
    hosts = [_host(session, f"web-{i}") for i in range(3)]
    for h in hosts:
        _deploy(session, reg, h, [_c()])
    # repo etiketi cok mimarili index'e isaret eder; platform manifesti calisan imajla ayni
    session.add(RepoImageRef(repo_id=1, path="Dockerfile", blob_sha="b", kind="dockerfile", line_no=1, raw_ref="x",
                             image_name=f"{REG}/team/web:1", status="resolved"))
    session.commit()
    resolve_refs(session, cfg, reg)
    session.commit()
    ref = session.execute(select(RepoImageRef)).scalar_one()
    assert (ref.digest, ref.platform_digest) == (INDEX, OLD)

    _, _, worker = _scan(session, cfg, reg)
    assert [d for _, d, _ in reg.pulls] == [OLD]
    assert worker.calls == ["trivy_image_sbom", "trivy_sbom_match"]
    assert session.execute(select(func.count()).select_from(Image)).scalar_one() == 1
    assert _findings(session, OLD) == OPEN
    assert session.get(Image, OLD).seen_running_at is not None


def test_host_images_are_pulled_only_when_the_flag_is_on(session, cfg):
    reg = Registry()
    _deploy(session, reg, _host(session), [_c()])
    cfg.include_host_images = False
    assert acquisition_targets(session, cfg) == []
    _, _, worker = _scan(session, cfg, reg)
    assert reg.pulls == [] and worker.calls == []
    assert acquire_image(session, cfg, OLD, reg, Worker()) == "skipped"  # repo referansi da yok -> cekim kaynagi yok
    cfg.include_host_images = True
    session.rollback()
    outcomes, _, _ = _scan(session, cfg, reg)
    assert outcomes == {OLD: "ready"} and reg.pulls == [(f"{REG}/team/web", OLD, "linux/amd64")]


def test_unverified_or_local_images_are_never_pulled(session, cfg):
    reg = Registry()
    h = _host(session)
    _deploy(session, reg, h, [
        _c("local", image_id="sha256:" + "7" * 64, repo_digests=[]),
        _c("disari", image_id="sha256:" + "8" * 64, repo_digests=[f"docker.io/library/nginx@{NEW}"]),
    ])
    assert acquisition_targets(session, cfg) == []
    assert all(call[0].startswith(REG) for call in reg.limit_calls)


# --- IMAGE_NOT_RUNNING ve korumalar ------------------------------------------------------------------


def test_redeploy_closes_old_digest_as_not_running_and_new_digest_gets_own_findings(session, cfg):
    reg = Registry()
    h = _host(session)
    _deploy(session, reg, h, [_c()])
    _scan(session, cfg, reg)
    _deploy(session, reg, h, [_new()])
    _, summary, _ = _scan(session, cfg, reg, Worker(_report("CVE-2099-2000")))
    assert _findings(session, OLD) == NOT_RUNNING and _findings(session, NEW) == OPEN
    assert summary["resolved_unreferenced"] == 1
    event = session.execute(select(ImageFindingEvent).where(ImageFindingEvent.event_type == "RESOLVED")).scalar_one()
    assert event.reason == "IMAGE_NOT_RUNNING"
    _deploy(session, reg, h, [_c()])  # geri alma
    _scan(session, cfg, reg)
    assert _findings(session, OLD) == [("REOPENED", None)] and _findings(session, NEW) == NOT_RUNNING


def test_digest_still_running_elsewhere_or_referenced_by_a_repo_stays_open(session, cfg):
    reg = Registry()
    a, b = _host(session, "a"), _host(session, "b")
    _deploy(session, reg, a, [_c()])
    _deploy(session, reg, b, [_c()])
    _scan(session, cfg, reg)
    _deploy(session, reg, a, [_new()])
    _scan(session, cfg, reg)
    assert _findings(session, OLD) == OPEN
    ref = RepoImageRef(repo_id=1, path="Dockerfile", blob_sha="b", kind="dockerfile", line_no=1, raw_ref="x",
                       image_name=f"{REG}/team/web:1", status="resolved", digest=INDEX, platform_digest=OLD, digest_resolved_at=NOW)
    session.add(ref)
    session.commit()
    _deploy(session, reg, b, [_new()])
    _scan(session, cfg, reg)
    assert _findings(session, OLD) == OPEN, "repo referansi varken kapanmaz"
    ref.is_current = False
    session.commit()
    _scan(session, cfg, reg)
    assert _findings(session, OLD) == NOT_RUNNING


@pytest.mark.parametrize("status,trusted", [
    ("partial", True), ("ok", False), ("error", True), ("no_docker_access", True), ("no_runtime", True), ("not_collected", False),
])
def test_failed_or_untrusted_inventory_never_closes(session, cfg, status, trusted):
    reg = Registry()
    h = _host(session)
    _deploy(session, reg, h, [_c()])
    _scan(session, cfg, reg)
    _deploy(session, reg, h, [], status=status, trusted=trusted)
    _scan(session, cfg, reg)
    assert _findings(session, OLD) == OPEN


@pytest.mark.parametrize("status,trusted", [("partial", True), ("ok", False)])
def test_image_change_seen_by_untrusted_inventory_holds_old_digest_until_confirmed(session, cfg, status, trusted):
    reg = Registry()
    h = _host(session)
    _deploy(session, reg, h, [_c()])
    _scan(session, cfg, reg)
    _deploy(session, reg, h, [_new()], status=status, trusted=trusted)
    _scan(session, cfg, reg)
    assert held_digests(session) == [OLD] and _findings(session, OLD) == OPEN
    _deploy(session, reg, h, [_new()])  # gate'ten gecmis envanter dogruladi
    _scan(session, cfg, reg)
    assert held_digests(session) == [] and _findings(session, OLD) == NOT_RUNNING


@pytest.mark.parametrize("error", [registry_mod.ERR_TRANSIENT, registry_mod.ERR_RATE_LIMITED])
def test_old_digest_is_held_while_new_image_identity_is_unknown(session, cfg, error):
    reg = Registry()
    h = _host(session)
    _deploy(session, reg, h, [_c()])
    _scan(session, cfg, reg)
    reg.errors[NEW] = RegistryError(error, "x")
    _deploy(session, reg, h, [_new()])
    _scan(session, cfg, reg)
    assert _findings(session, OLD) == OPEN
    reg.errors.clear()
    check_origins(session, [REG], 100, None, reg)
    session.commit()
    _scan(session, cfg, reg)
    assert _findings(session, OLD) == NOT_RUNNING


def test_released_hold_does_not_come_back_on_a_later_reverification(session, cfg):
    reg = Registry()
    h = _host(session)
    _deploy(session, reg, h, [_c()])
    _scan(session, cfg, reg)
    _deploy(session, reg, h, [_new()])
    _scan(session, cfg, reg)
    assert _findings(session, OLD) == NOT_RUNNING
    assert session.execute(select(ImageInstance.held_digest)).scalar_one() is None
    reg.errors[NEW] = RegistryError(registry_mod.ERR_TRANSIENT, "x")
    retagged = _c(digest=NEW, image_id=NEW_CFG, repo_digests=[f"{REG}/team/web@{NEW}", f"{REG}/team/web2@{NEW}"])
    _deploy(session, reg, h, [retagged])
    _scan(session, cfg, reg)
    assert _findings(session, OLD) == NOT_RUNNING
    assert session.execute(select(func.count()).select_from(ImageFindingEvent).where(ImageFindingEvent.event_type == "REOPENED")).scalar_one() == 0


def test_unreadable_new_image_info_holds_old_digest(session, cfg):
    reg = Registry()
    h = _host(session)
    _deploy(session, reg, h, [_c()])
    _scan(session, cfg, reg)
    _deploy(session, reg, h, [_c(image_id=NEW_CFG, repo_digests=None)])
    _scan(session, cfg, reg)
    assert _findings(session, OLD) == OPEN


def test_runtime_storage_change_with_same_content_causes_no_churn(session, cfg):
    """Classic store (.Image = config digest) -> containerd store (.Image = index digest): ayni platform imaji."""
    reg = Registry()
    h = _host(session)
    _deploy(session, reg, h, [_c()])
    _scan(session, cfg, reg)
    switched = _c(digest=OLD_INDEX, image_id=OLD_INDEX)
    _deploy(session, reg, h, [switched], verify=False)
    _scan(session, cfg, reg)
    assert _findings(session, OLD) == OPEN, "dogrulama beklerken kapanmaz"
    check_origins(session, [REG], 100, None, reg)
    session.commit()
    _scan(session, cfg, reg)
    assert _findings(session, OLD) == OPEN
    assert session.execute(select(func.count()).select_from(ImageFindingEvent).where(ImageFindingEvent.event_type == "RESOLVED")).scalar_one() == 0


def test_renamed_container_copies_known_identity_without_network_or_churn(session, cfg):
    reg = Registry()
    h = _host(session)
    _deploy(session, reg, h, [_c("task.1")])
    _scan(session, cfg, reg)
    calls = len(reg.limit_calls)
    _deploy(session, reg, h, [_c("task.2")], verify=False)
    row = session.execute(select(ImageInstance).where(ImageInstance.container_name == "task.2")).scalar_one()
    assert (row.origin, row.platform_digest) == ("registry_verified", OLD) and len(reg.limit_calls) == calls
    _, summary, _ = _scan(session, cfg, reg)
    assert summary["resolved_unreferenced"] == 0 and _findings(session, OLD) == OPEN


def test_failed_reverification_keeps_identity_of_the_still_running_image(session, cfg):
    reg = Registry()
    h = _host(session)
    _deploy(session, reg, h, [_c()])
    _scan(session, cfg, reg)
    del reg.manifests[OLD]  # registry'den silindi
    moved = _c(repo_digests=[f"{REG}/team/web@{OLD}", f"{REG}/team/web-kopya@{OLD}"])
    _deploy(session, reg, h, [moved])
    row = session.execute(select(ImageInstance)).scalar_one()
    session.refresh(row)
    assert (row.origin, row.platform_digest) == ("registry_not_found", OLD)
    _scan(session, cfg, reg)
    assert _findings(session, OLD) == OPEN


def test_stopped_container_and_disabled_host(session, cfg):
    reg = Registry()
    h = _host(session)
    _deploy(session, reg, h, [_c()])
    _scan(session, cfg, reg)
    h.enabled = False
    session.commit()
    _scan(session, cfg, reg)
    assert _findings(session, OLD) == OPEN, "devre disi host'un son bilinen imajlari acik kalir"
    _deploy(session, reg, h, [])
    _scan(session, cfg, reg)
    assert _findings(session, OLD) == NOT_RUNNING


def test_flag_off_does_not_close_findings_of_running_images(session, cfg):
    reg = Registry()
    _deploy(session, reg, _host(session), [_c()])
    _scan(session, cfg, reg)
    cfg.include_host_images = False
    _scan(session, cfg, reg)
    assert _findings(session, OLD) == OPEN


def test_running_inventory_is_not_purged(session, cfg):
    reg = Registry()
    _deploy(session, reg, _host(session), [_c()])
    _scan(session, cfg, reg)
    session.execute(text("UPDATE images SET updated_at = now() - interval '90 days'"))
    session.commit()
    assert reconcile(session, cfg)["sbom_purged"] == 0
    assert digests_in_use(session) == {OLD}


# --- repo cozumu: platform digest, tasima, hiz siniri --------------------------------------------------


def _repo_ref(session, name=f"{REG}/team/web:1", **kw):
    r = RepoImageRef(repo_id=1, path="Dockerfile", blob_sha="b", kind="dockerfile", line_no=1, raw_ref=name, image_name=name,
                     status="resolved", **kw)
    session.add(r)
    session.commit()
    return r


def test_index_keyed_image_is_moved_to_platform_digest_with_its_history(session, cfg):
    session.add(Image(digest=INDEX, status="ready", sbom_gz=gzip.compress(SBOM), component_count=1))
    session.commit()
    ref = _repo_ref(session, digest=INDEX, digest_resolved_at=NOW)
    match_image(session, cfg, session.get(Image, INDEX), FRESH, Worker())
    session.commit()
    first_seen = session.execute(select(ImageFinding.first_seen_at)).scalar_one()
    resolve_refs(session, cfg, Registry())
    session.commit()
    session.expire_all()
    assert ref.platform_digest == OLD and session.get(Image, INDEX) is None and session.get(Image, OLD).sbom_gz
    row = session.execute(select(ImageFinding)).scalar_one()
    assert (row.image_digest, row.lifecycle_status, row.first_seen_at) == (OLD, "OPEN", first_seen)
    assert reconcile(session, cfg)["resolved_unreferenced"] == 0


def test_moved_tag_with_failing_platform_lookup_keeps_old_reference(session, cfg):
    reg = Registry()
    ref = _repo_ref(session, digest=INDEX, platform_digest=OLD, digest_resolved_at=NOW - dt.timedelta(days=3))
    reg.tags[f"{REG}/team/web:1"] = "sha256:" + "9" * 64
    reg.errors["sha256:" + "9" * 64] = RegistryError(registry_mod.ERR_TRANSIENT, "reset")
    assert resolve_refs(session, cfg, reg)["failed"] == 1
    session.commit()
    assert (ref.digest, ref.platform_digest) == (INDEX, OLD) and ref.resolve_error.startswith("transient")


def test_unchanged_tag_does_not_refetch_the_manifest(session, cfg):
    reg = Registry()
    _repo_ref(session, digest=INDEX, platform_digest=OLD, digest_resolved_at=NOW - dt.timedelta(days=3))
    resolve_refs(session, cfg, reg)
    assert reg.limit_calls == []


def test_missing_platform_is_recorded_and_not_retried_every_cycle(session, cfg):
    reg = Registry()
    reg.errors[INDEX] = RegistryError(registry_mod.ERR_PLATFORM, "linux/amd64")
    ref = _repo_ref(session)
    resolve_refs(session, cfg, reg)
    session.commit()
    assert (ref.digest, ref.platform_digest) == (INDEX, None) and ref.resolve_error.startswith("platform_not_found")
    assert resolve_refs(session, cfg, reg)["names"] == 0


def test_rate_limit_stops_resolution_for_this_cycle(session, cfg):
    reg = Registry()
    for i in range(3):
        _repo_ref(session, name=f"{REG}/team/app{i}:1")
    reg.tags = {f"{REG}/team/app{i}:1": RegistryError(registry_mod.ERR_RATE_LIMITED, "429") for i in range(3)}
    assert resolve_refs(session, cfg, reg) == {"names": 3, "resolved": 0, "failed": 1, "deferred": 2}


def test_rate_limited_pull_does_not_burn_an_attempt(session, cfg):
    reg = Registry()
    _deploy(session, reg, _host(session), [_c()])
    reg.errors[OLD] = RegistryError(registry_mod.ERR_RATE_LIMITED, "toomanyrequests")
    for _ in range(8):
        session.execute(text("UPDATE images SET updated_at = now() - interval '2 days'"))
        session.commit()
        session.expire_all()
        assert acquire_image(session, cfg, OLD, reg, Worker()) == "rate_limited"
        session.commit()
    img = session.get(Image, OLD)
    assert (img.status, img.pull_attempts) == ("pending", 0) and img.last_error.startswith("rate_limited")


def test_second_repository_is_tried_when_the_first_cannot_serve_the_digest(session, cfg):
    reg = Registry()
    _deploy(session, reg, _host(session), [_c()])
    _repo_ref(session, name=f"{REG}/mirror/web:1", digest=OLD, platform_digest=OLD, digest_resolved_at=NOW)
    reg.errors[(f"{REG}/team/web", OLD)] = RegistryError(registry_mod.ERR_NOT_FOUND, "silinmis")
    assert acquire_image(session, cfg, OLD, reg, Worker()) == "ready"
    assert [p[0] for p in reg.pulls] == [f"{REG}/mirror/web:1"]


@pytest.mark.parametrize("stderr,expected", [
    ("GET https://r/v2/a/manifests/x: unexpected status code 429 Too Many Requests", registry_mod.ERR_RATE_LIMITED),
    ("TOOMANYREQUESTS: You have reached your pull rate limit", registry_mod.ERR_RATE_LIMITED),
    ("GET https://r/v2/a: MANIFEST_UNKNOWN: manifest unknown", registry_mod.ERR_NOT_FOUND),
    ("unexpected status code 404 Not Found", registry_mod.ERR_NOT_FOUND),
    ("UNAUTHORIZED: authentication required", registry_mod.ERR_UNAUTHORIZED),
    ("unexpected status code 403 Forbidden", registry_mod.ERR_UNAUTHORIZED),
    # digest / port icindeki rakamlar kalici hata SAYILMAZ
    ("Get https://r/v2/a/blobs/sha256:" + "ab404401403429cd" * 4 + ": connection reset by peer", registry_mod.ERR_TRANSIENT),
    ("dial tcp 10.4.0.4:4040: i/o timeout", registry_mod.ERR_TRANSIENT),
    ("dial tcp: lookup registry on 127.0.0.11:53: read udp 172.18.0.2:40429->127.0.0.11:53: i/o timeout", registry_mod.ERR_TRANSIENT),
    ("unexpected status code 503 Service Unavailable", registry_mod.ERR_TRANSIENT),
])
def test_registry_error_classification(stderr, expected):
    assert _classify_stderr(stderr) == expected


def test_advisory_without_cve_id_is_kept(session, cfg):
    reg = Registry()
    _deploy(session, reg, _host(session), [_c()])
    _scan(session, cfg, reg, Worker(_report("GHSA-aaaa-bbbb-cccc", "TEMP-0000000-ABCDEF")))
    ids = sorted(f.canonical_vulnerability_id for f in session.execute(select(ImageFinding)).scalars())
    assert ids == ["GHSA-aaaa-bbbb-cccc", "TEMP-0000000-ABCDEF"]


# --- panel -------------------------------------------------------------------------------------------


def _client(engine, role="admin"):
    from core.auth import hash_password
    from core.models import User

    with sessionmaker(bind=engine)() as s:
        s.execute(text("DELETE FROM sessions"))
        s.execute(text("DELETE FROM users WHERE username = 'a2user'"))
        s.add(User(username="a2user", password_hash=hash_password("Sifre-123456!"), role=role, is_active=True))
        s.commit()
    from app.main import app

    client = TestClient(app, base_url="https://testserver")
    client.__enter__()
    page = client.get("/login")
    token = page.text.split('name="csrf_token" value="')[1].split('"')[0]
    r = client.post("/login", data={"username": "a2user", "password": "Sifre-123456!", "csrf_token": token}, follow_redirects=False)
    assert r.status_code == 303, r.text
    return client


def _csrf(client, path):
    return client.get(path).text.split('name="csrf_token" value="')[1].split('"')[0]


def test_pages_separate_exact_and_approximate_sources_and_list_not_assessed(engine, session, cfg):
    reg = Registry()
    h = _host(session, "web-prod-1")
    evil = "<script>alert(1)</script>"
    _deploy(session, reg, h, [_c(), RunningContainer(name=evil, image_ref=f'"><img src=x onerror=alert(2)>', image_id="sha256:" + "7" * 64,
                                                      repo_digests=[], os="linux", arch="amd64")])
    _repo_ref(session, digest=INDEX, platform_digest=OLD, digest_resolved_at=NOW)
    _scan(session, cfg, reg)
    finding_id = session.execute(select(ImageFinding.id)).scalar_one()
    client = _client(engine)
    pages = {p: client.get(p) for p in (
        "/infra", "/infra/images", f"/infra/images/{OLD}", "/infra/findings?view=all", f"/infra/findings/{finding_id}",
        f"/infra/servers/{h.id}", "/coverage", "/blast-radius?q=CVE-2099-1000")}
    for path, r in pages.items():
        assert r.status_code == 200, path
        assert evil not in r.text and "<img src=x" not in r.text, path
    assert "kaynak: kesin" in pages[f"/infra/images/{OLD}"].text and "kaynak: repo / yaklaşık" in pages[f"/infra/images/{OLD}"].text
    # Bulgu listesi sadelestirildi (2026-12-06): imaj hucresinde calistigi sunucu adi kalir.
    assert "Sunucuda çalışan (kesin)" in pages["/infra/images"].text and "Repo (yaklaşık)" in pages["/infra/images"].text
    assert "web-prod-1" in pages["/infra/findings?view=all"].text and "web-prod-1" in pages[f"/infra/findings/{finding_id}"].text
    assert "web-prod-1" in pages["/blast-radius?q=CVE-2099-1000"].text
    assert "1</strong> sunucu etkilenen imajları" in pages["/blast-radius?q=CVE-2099-1000"].text
    assert "LOCAL_BUILD" in pages["/coverage"].text and "1 / 2" in pages["/coverage"].text
    assert "NOT_ASSESSED: LOCAL_BUILD" in pages[f"/infra/servers/{h.id}"].text
    assert "1 açık bulgu" in pages[f"/infra/servers/{h.id}"].text


def test_deleting_a_host_closes_only_images_used_nowhere_else(engine, session, cfg):
    reg = Registry()
    a, b = _host(session, "a"), _host(session, "b")
    _deploy(session, reg, a, [_c("ortak"), _new("yalniz")])
    _deploy(session, reg, b, [_c("ortak")])
    _scan(session, cfg, reg)
    client = _client(engine)
    token = _csrf(client, f"/infra/servers/{a.id}")
    r = client.post(f"/infra/servers/{a.id}/delete", data={"csrf_token": token}, follow_redirects=False)
    assert r.status_code == 303
    assert _findings(session, NEW) == [("RESOLVED", "HOST_REMOVED")] and _findings(session, OLD) == OPEN
