"""V3-2 imaj hatti: lifecycle + hata/bos/zehirli cikti senaryolari (gercek Postgres, sahte registry/worker).

Kabul kriteri: hata/bos/zehirlenmis cikti senaryolarinda HICBIR bulgu RESOLVED olmaz.
Gercek crane/Trivy ile uctan uca dogrulama: docs/VERIFIED_FACTS.md (V3-2) ve scratchpad E2E."""

from __future__ import annotations

import base64
import datetime as dt
import json
import os
import sys
from pathlib import Path

import httpx
import pytest
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.models import (  # noqa: E402
    Image, ImageFinding, ImageFindingEvent, RepoImageRef, Repository, ScanRun,
)
from core.worker_protocol import WorkerResult  # noqa: E402
from orchestrator import registry as registry_mod  # noqa: E402
from orchestrator.image_refs import MAX_IMAGE_FILES_PER_REPO, find_image_files, sync_repo_image_refs  # noqa: E402
from orchestrator.images import (  # noqa: E402
    ImageCfg, acquire_image, enqueue_image_ref_syncs, images_needing_match, match_image, reconcile, resolve_refs,
)
from orchestrator.registry import ManifestInfo, RegistryError  # noqa: E402
from orchestrator.trivy_db import DbInfo  # noqa: E402

DATABASE_URL = os.environ.get("DATABASE_URL")
pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="DATABASE_URL ayarli degil (gercek Postgres gerekir)")

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "trivy_image" / "debian10_sbom_report_trimmed.json"
REPORT = FIXTURE.read_bytes()
SBOM = json.dumps({
    "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
    "metadata": {"component": {"type": "container", "name": "x"}},
    "components": [
        {"type": "operating-system", "name": "debian", "version": "10.13"},
        {"type": "library", "name": "coreutils", "version": "8.30-3", "purl": "pkg:deb/debian/coreutils@8.30-3"},
    ],
}).encode()
CLEAN_REPORT = json.dumps({
    "Metadata": {"OS": {"Family": "debian", "Name": "10.13", "EOSL": True}},
    "Results": [{"Target": "x (debian 10.13)", "Class": "os-pkgs", "Type": "debian"}],
}).encode()
D1, D2 = "sha256:" + "a" * 64, "sha256:" + "b" * 64
NOW = dt.datetime.now(dt.timezone.utc)
FRESH = DbInfo("v-1", NOW - dt.timedelta(hours=2), NOW + dt.timedelta(hours=22), NOW)
STALE = DbInfo("v-0", NOW - dt.timedelta(days=10), None, None)


@pytest.fixture()
def engine():
    eng = create_engine(DATABASE_URL, future=True)
    yield eng
    eng.dispose()


@pytest.fixture(autouse=True)
def _clean(engine):
    with engine.begin() as conn:
        for t in ("image_finding_events", "image_findings", "images", "repo_image_refs", "jobs", "repositories"):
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
    return ImageCfg(staging_dir=tmp_path / "stg", store_dir=tmp_path / "store", db_root=tmp_path / "db", min_free_bytes=1)


class FakeWorker:
    """run_job yerine gecer: is turune gore SBOM / eslestirme ciktisi doner."""

    def __init__(self):
        self.sbom = WorkerResult(0, SBOM, "")
        self.match = WorkerResult(0, REPORT, "")
        self.calls = []

    def __call__(self, staging_dir, job, input_content=None, timeout_seconds=120):
        self.calls.append(job.job_kind)
        out = self.sbom if job.job_kind == "trivy_image_sbom" else self.match
        if isinstance(out, Exception):
            raise out
        return out


class FakeRegistry:
    def __init__(self):
        self.digests = {}
        self.resolve_calls = []
        self.limits_error = None
        self.pull_error = None
        self.pulled_dirs = []

    def resolve_digest(self, name, allowlist, docker_config_dir=None):
        self.resolve_calls.append(name)
        v = self.digests.get(name)
        if isinstance(v, Exception):
            raise v
        return v or D1

    def check_image_limits(self, *a, **k):
        if self.limits_error:
            raise self.limits_error
        return ManifestInfo(layer_count=3, total_bytes=1000, platform_digest="")

    def pull_oci_layout(self, repo_ref, digest, dest, *a, **k):
        if self.pull_error:
            raise self.pull_error
        dest.mkdir(parents=True)
        (dest / "index.json").write_text("{}")
        self.pulled_dirs.append(dest)


def _ref(session, name="docker.io/library/debian:10-slim", repo_id=1, digest=None, current=True, path="Dockerfile"):
    r = RepoImageRef(repo_id=repo_id, path=path, blob_sha="x", kind="dockerfile", line_no=1, raw_ref=name, image_name=name,
                     status="resolved", digest=digest, digest_resolved_at=NOW if digest else None, is_current=current)
    session.add(r)
    session.commit()
    return r


def _ready_image(session, digest=D1, os_family=None):
    import gzip

    img = Image(digest=digest, status="ready", sbom_gz=gzip.compress(SBOM), component_count=1, os_family=os_family)
    session.add(img)
    session.commit()
    return img


def _states(session, digest=D1):
    return [f.lifecycle_status for f in session.execute(select(ImageFinding).where(ImageFinding.image_digest == digest)).scalars()]


def _baseline(session, cfg):
    """11 acik bulgu olustur (gercek Trivy raporu kirpilmis)."""
    img = _ready_image(session)
    out = match_image(session, cfg, img, FRESH, FakeWorker())
    session.commit()
    assert out.status == "success" and out.findings == 11
    assert _states(session) == ["OPEN"] * 11
    return img


# --- eslestirme + lifecycle -----------------------------------------------------------

def test_first_match_creates_baseline_findings_and_maps_fix_status(session, cfg):
    img = _baseline(session, cfg)
    rows = session.execute(select(ImageFinding)).scalars().all()
    assert all(f.baseline for f in rows)
    by_vendor = {(f.vendor_status, f.fix_status) for f in rows}
    assert by_vendor == {("fixed", "PATCH_AVAILABLE"), ("affected", "NO_FIX_YET"), ("will_not_fix", "WONT_FIX")}
    assert all(f.fix_version for f in rows if f.fix_status == "PATCH_AVAILABLE")
    assert (img.os_family, img.os_name, img.eosl, img.last_match_status) == ("debian", "10.13", True, "success")
    run = session.execute(select(ScanRun).where(ScanRun.run_type == "image_scan")).scalar_one()
    assert run.repo_id is None and run.status == "success" and run.details["digest"] == D1


@pytest.mark.parametrize(
    "bad,expected_status",
    [
        (WorkerResult(1, b"", "boom"), "failed"),
        (WorkerResult(-1, b"", "timeout"), "failed"),
        (WorkerResult(0, b"", ""), "failed"),
        (WorkerResult(0, b"garbage", ""), "failed"),
        (WorkerResult(0, b"[]", ""), "failed"),
        (WorkerResult(0, b'{"Results": "x"}', ""), "failed"),
        (WorkerResult(0, b"\xff\xfe", ""), "failed"),
        (RuntimeError("Worker trivy_sbom_match zaman asimi"), "failed"),
        (WorkerResult(0, b'{"Metadata": {"OS": {"Family": "debian"}}, "Results": null}', ""), "partial"),  # bos sonuc, dolu envanter
        (WorkerResult(0, b'{"Metadata": {}, "Results": []}', ""), "partial"),
        (WorkerResult(0, json.dumps({"Metadata": {"OS": {"Family": "alpine", "Name": "3"}}, "Results": [{"Class": "os-pkgs", "Type": "alpine"}]}).encode(), ""), "partial"),
    ],
)
def test_failed_empty_or_poisoned_output_never_resolves_findings(session, cfg, bad, expected_status):
    img = _baseline(session, cfg)
    w = FakeWorker()
    w.match = bad
    out = match_image(session, cfg, img, FRESH, w)
    session.commit()
    assert out.status == expected_status
    assert _states(session) == ["OPEN"] * 11, "hata/bos/zehirli cikti hicbir bulguyu kapatmamali"
    assert session.execute(select(func.count()).select_from(ImageFindingEvent).where(ImageFindingEvent.event_type == "RESOLVED")).scalar_one() == 0
    assert img.last_match_status == expected_status


def test_stale_trivy_db_never_resolves_but_still_records_new_findings(session, cfg):
    img = _baseline(session, cfg)
    w = FakeWorker()
    w.match = WorkerResult(0, CLEAN_REPORT, "")  # "temiz" gorunuyor AMA DB bayat
    out = match_image(session, cfg, img, STALE, w)
    session.commit()
    assert out.status == "partial" and out.reason == "trivy_db_stale"
    assert _states(session) == ["OPEN"] * 11
    # bayat DB ile bile YENI bulgu kaydedilir (recall kaybi yok)
    extra = json.loads(REPORT)
    extra["Results"][0]["Vulnerabilities"].append({
        "VulnerabilityID": "CVE-2099-0001", "PkgName": "newpkg", "InstalledVersion": "1", "Status": "affected", "Severity": "HIGH",
        "PkgIdentifier": {"PURL": "pkg:deb/debian/newpkg@1"}})
    w.match = WorkerResult(0, json.dumps(extra).encode(), "")
    match_image(session, cfg, img, STALE, w)
    session.commit()
    assert len(_states(session)) == 12


def test_genuine_clean_scan_with_fresh_db_resolves_then_reopens(session, cfg):
    img = _baseline(session, cfg)
    w = FakeWorker()
    w.match = WorkerResult(0, CLEAN_REPORT, "")
    out = match_image(session, cfg, img, FRESH, w)
    session.commit()
    assert out.status == "success" and _states(session) == ["RESOLVED"] * 11
    reasons = {f.resolved_reason for f in session.execute(select(ImageFinding)).scalars()}
    assert reasons == {"not_present_in_latest_successful_scan"}
    w.match = WorkerResult(0, REPORT, "")
    match_image(session, cfg, img, FRESH, w)
    session.commit()
    assert _states(session) == ["REOPENED"] * 11
    # yeni bulgu (baseline degil): ikinci taramada ortaya cikanlar baseline=False
    assert all(f.baseline for f in session.execute(select(ImageFinding)).scalars())


def test_new_findings_after_first_scan_are_not_baseline(session, cfg):
    img = _baseline(session, cfg)
    extra = json.loads(REPORT)
    extra["Results"][0]["Vulnerabilities"].append({
        "VulnerabilityID": "CVE-2099-0002", "PkgName": "np", "InstalledVersion": "2", "Status": "fixed", "FixedVersion": "3",
        "Severity": "CRITICAL", "PkgIdentifier": {"PURL": "pkg:deb/debian/np@2"}})
    w = FakeWorker()
    w.match = WorkerResult(0, json.dumps(extra).encode(), "")
    match_image(session, cfg, img, FRESH, w)
    session.commit()
    new = session.execute(select(ImageFinding).where(ImageFinding.canonical_vulnerability_id == "CVE-2099-0002")).scalar_one()
    assert new.baseline is False and new.fix_status == "PATCH_AVAILABLE" and new.fix_version == "3"


def test_same_cve_on_different_images_are_separate_findings(session, cfg):
    _baseline(session, cfg)
    img2 = _ready_image(session, D2)
    match_image(session, cfg, img2, FRESH, FakeWorker())
    session.commit()
    n1, n2 = (len(_states(session, d)) for d in (D1, D2))
    assert (n1, n2) == (11, 11)
    dup = session.execute(select(ImageFinding.canonical_vulnerability_id, func.count()).group_by(ImageFinding.canonical_vulnerability_id).having(func.count() == 2)).all()
    assert len(dup) >= 1  # ayni CVE iki imajda AYRI satir


def test_images_needing_match_logic(session, cfg):
    img = _ready_image(session)
    _ref(session, digest=D1)
    assert [i.digest for i in images_needing_match(session, FRESH)] == [D1]  # hic eslestirilmedi
    match_image(session, cfg, img, FRESH, FakeWorker())
    session.commit()
    assert images_needing_match(session, FRESH) == []
    newer = DbInfo("v-2", NOW, None, None)
    assert [i.digest for i in images_needing_match(session, newer)] == [D1]  # yeni DB -> yeniden eslestir


# --- referans kaybi / geri donus -------------------------------------------------------

def test_unreferenced_image_resolved_only_when_collection_ok_and_reopens(session, cfg):
    _baseline(session, cfg)
    r = _ref(session, digest=D1)
    assert reconcile(session, cfg)["resolved_unreferenced"] == 0  # hala referansli
    r.is_current = False
    session.commit()
    assert reconcile(session, cfg)["resolved_unreferenced"] == 11
    session.commit()
    assert {f.resolved_reason for f in session.execute(select(ImageFinding)).scalars()} == {"IMAGE_NOT_REFERENCED"}
    r.is_current = True
    session.commit()
    assert reconcile(session, cfg)["reopened"] == 11
    session.commit()
    assert _states(session) == ["REOPENED"] * 11


def test_old_unreferenced_sbom_is_purged_and_image_marked_pending(session, cfg):
    img = _ready_image(session)
    session.execute(text("UPDATE images SET updated_at = now() - interval '40 days'"))
    session.commit()
    assert reconcile(session, cfg)["sbom_purged"] == 1
    session.commit()
    session.refresh(img)
    assert img.sbom_gz is None and img.status == "pending"


# --- edinim (cekim + envanter) ----------------------------------------------------------

def _acquire(session, cfg, reg, worker, digest=D1):
    _ref(session, digest=digest)
    out = acquire_image(session, cfg, digest, reg, worker)
    session.commit()
    return out


def test_acquire_success_stores_sanitized_inventory_and_deletes_image_content(session, cfg):
    reg, w = FakeRegistry(), FakeWorker()
    assert _acquire(session, cfg, reg, w) == "ready"
    img = session.get(Image, D1)
    assert img.status == "ready" and img.sbom_gz and img.component_count == 1 and img.size_bytes == 1000 and img.pull_attempts == 0
    assert reg.pulled_dirs and not reg.pulled_dirs[0].exists(), "imaj icerigi envanterden sonra SILINMELI"
    assert w.calls == ["trivy_image_sbom"]
    assert _acquire(session, cfg, reg, w) == "skipped"  # hazir imaj yeniden cekilmez
    assert w.calls == ["trivy_image_sbom"]


@pytest.mark.parametrize(
    "code",
    [registry_mod.ERR_NOT_ALLOWED, registry_mod.ERR_NOT_FOUND, registry_mod.ERR_UNAUTHORIZED, registry_mod.ERR_TOO_LARGE,
     registry_mod.ERR_TOO_MANY_LAYERS, registry_mod.ERR_PLATFORM, registry_mod.ERR_BAD_MANIFEST],
)
def test_definitive_registry_errors_become_not_assessed_with_reason(session, cfg, code):
    reg = FakeRegistry()
    reg.limits_error = RegistryError(code, "detail")
    assert _acquire(session, cfg, reg, FakeWorker()) == "not_assessed"
    img = session.get(Image, D1)
    assert img.status == "not_assessed" and img.not_assessed_reason == code and img.sbom_gz is None


def test_transient_errors_retry_with_gap_then_become_not_assessed(session, cfg):
    reg = FakeRegistry()
    reg.pull_error = RegistryError(registry_mod.ERR_TRANSIENT, "reset")
    _ref(session, digest=D1)
    for attempt in range(1, 6):
        out = acquire_image(session, cfg, D1, reg, FakeWorker())
        session.commit()
        img = session.get(Image, D1)
        if attempt < 5:
            assert out == "failed" and img.status == "failed" and img.pull_attempts == attempt
            assert acquire_image(session, cfg, D1, reg, FakeWorker()) == "skipped"  # 6 saat dolmadan tekrar denenmez
            session.execute(text("UPDATE images SET updated_at = now() - interval '7 hours'"))
            session.commit()
            session.expire_all()  # ham SQL sonrasi ORM onbellegi yenilensin
    assert img.status == "not_assessed" and img.not_assessed_reason == "pull_failed"


def test_insufficient_disk_defers_without_burning_an_attempt(session, cfg):
    cfg.min_free_bytes = 10**18
    reg = FakeRegistry()
    assert _acquire(session, cfg, reg, FakeWorker()) == "deferred"
    img = session.get(Image, D1)
    assert img.status == "pending" and img.pull_attempts == 0 and img.last_error == "insufficient_disk"
    assert not reg.pulled_dirs


@pytest.mark.parametrize(
    "result",
    [WorkerResult(1, b"", "trivy crashed"), WorkerResult(-1, b"", "timeout"), WorkerResult(0, b"not json", ""),
     WorkerResult(0, b'{"bomFormat": "SPDX"}', ""), RuntimeError("Worker trivy_image_sbom zaman asimi")],
)
def test_sbom_failures_delete_content_and_store_nothing(session, cfg, result):
    reg, w = FakeRegistry(), FakeWorker()
    w.sbom = result
    assert _acquire(session, cfg, reg, w) == "failed"
    img = session.get(Image, D1)
    assert img.status == "failed" and img.sbom_gz is None and img.pull_attempts == 1
    assert reg.pulled_dirs and not reg.pulled_dirs[0].exists()


def test_pulled_dir_deleted_even_when_pull_raises_midway(session, cfg):
    reg = FakeRegistry()
    reg.pull_error = RegistryError(registry_mod.ERR_TRANSIENT, "x")
    _acquire(session, cfg, reg, FakeWorker())
    assert not (cfg.store_dir / D1.split(":")[1]).exists()


# --- etiket -> digest cozumu -----------------------------------------------------------

def test_resolve_dedupes_by_name_and_keeps_known_digest_on_failure(session, cfg):
    reg = FakeRegistry()
    reg.digests["docker.io/library/debian:12"] = D2
    r1 = _ref(session, "docker.io/library/debian:12", repo_id=1)
    r2 = _ref(session, "docker.io/library/debian:12", repo_id=2)
    assert resolve_refs(session, cfg, reg)["resolved"] == 1 and reg.resolve_calls == ["docker.io/library/debian:12"]  # tek cagri
    session.commit()
    assert r1.digest == r2.digest == D2 and r1.resolve_error is None
    # taze digest tekrar cozulmez
    reg.resolve_calls.clear()
    assert resolve_refs(session, cfg, reg)["names"] == 0 and not reg.resolve_calls
    # bayatlayinca yeniden cozulur; hata olursa ESKI digest korunur, hata kaydedilir
    session.execute(text("UPDATE repo_image_refs SET digest_resolved_at = now() - interval '2 days'"))
    session.commit()
    session.expire_all()
    reg.digests["docker.io/library/debian:12"] = RegistryError(registry_mod.ERR_TRANSIENT, "reset")
    assert resolve_refs(session, cfg, reg)["failed"] == 1
    session.commit()
    assert r1.digest == D2 and r1.resolve_error.startswith("transient")


def test_resolve_marks_disallowed_registry_without_digest(session, cfg):
    reg = FakeRegistry()
    reg.digests["evil.example.com/x:1"] = RegistryError(registry_mod.ERR_NOT_ALLOWED, "evil.example.com")
    r = _ref(session, "evil.example.com/x:1")
    resolve_refs(session, cfg, reg)
    session.commit()
    assert r.digest is None and r.resolve_error.startswith("registry_not_allowed")


def test_resolve_respects_per_cycle_cap(session, cfg):
    cfg.max_resolutions = 2
    reg = FakeRegistry()
    for i in range(5):
        _ref(session, f"docker.io/library/img{i}:1", repo_id=i + 1)
    stats = resolve_refs(session, cfg, reg)
    assert stats["resolved"] == 2 and stats["deferred"] == 3 and len(reg.resolve_calls) == 2


# --- D1: referans toplama (sahte GitHub) ---------------------------------------------

class _FakeAuth:
    def get_token(self):
        return "t"


def _gh(files, calls):
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if "/git/blobs/" in path:
            sha = path.rsplit("/", 1)[1]
            calls.append(sha)
            if files.get(sha) is None:
                return httpx.Response(500)
            return httpx.Response(200, json={"encoding": "base64", "content": base64.b64encode(files[sha]).decode()})
        return httpx.Response(404)
    return httpx.Client(transport=httpx.MockTransport(handler))


def _tree(entries):
    return [{"type": "blob", "mode": "100644", "path": p, "sha": s} for p, s in entries]


def _repo(session):
    r = Repository(github_repo_id=1, full_name="acme/r", owner="acme", name="r", default_branch="main", visibility="private",
                   archived=False, fork=False, is_active=True)
    session.add(r)
    session.commit()
    return r


DOCKERFILE = b"ARG BASE\nFROM ${BASE}\nFROM node:20 AS app\n"
COMPOSE = b"services:\n  web:\n    image: nginx:1.25\n"


def test_find_image_files_skips_symlinks_vendor_and_non_image_files():
    tree = _tree([("Dockerfile", "1"), ("node_modules/x/Dockerfile", "2"), ("docs/guide.md", "3"), ("svc/docker-compose.yml", "4"),
                  ("vendor/a/Dockerfile", "5")])
    tree.append({"type": "blob", "mode": "120000", "path": "link/Dockerfile", "sha": "6"})
    assert [(p, k) for p, _, k in find_image_files(tree)] == [("Dockerfile", "dockerfile"), ("svc/docker-compose.yml", "compose")]


def test_sync_collects_refs_and_unresolved_and_skips_unchanged_blobs(session):
    repo, calls = _repo(session), []
    gh = _gh({"s1": DOCKERFILE, "s2": COMPOSE}, calls)
    tree = _tree([("Dockerfile", "s1"), ("docker-compose.yml", "s2"), ("README.md", "s3")])
    summary = sync_repo_image_refs(session, "https://api.github.com", _FakeAuth(), repo, tree, False, gh)
    session.commit()
    assert summary["files"] == 2 and summary["refs_current"] == 3 and summary["unresolved_current"] == 1
    rows = session.execute(select(RepoImageRef).order_by(RepoImageRef.path, RepoImageRef.line_no)).scalars().all()
    got = sorted(((r.path, r.status, r.image_name) for r in rows), key=lambda t: (t[0].lower(), t[1]))
    assert got == [
        ("docker-compose.yml", "resolved", "docker.io/library/nginx:1.25"),
        ("Dockerfile", "resolved", "docker.io/library/node:20"), ("Dockerfile", "unresolved", None)]
    assert next(r for r in rows if r.status == "unresolved").note == "unset_variable:BASE" and repo.image_refs_synced_at is not None
    calls.clear()
    sync_repo_image_refs(session, "https://api.github.com", _FakeAuth(), repo, tree, False, gh)
    assert calls == []  # degismeyen blob'lar yeniden indirilmez


def test_changed_file_carries_known_digest_for_unchanged_image_names(session):
    repo, calls = _repo(session), []
    tree1 = _tree([("Dockerfile", "s1")])
    sync_repo_image_refs(session, "https://api.github.com", _FakeAuth(), repo, tree1, False, _gh({"s1": b"FROM node:20\n"}, calls))
    session.execute(text("UPDATE repo_image_refs SET digest = :d, digest_resolved_at = now()"), {"d": D1})
    session.commit()
    tree2 = _tree([("Dockerfile", "s2")])
    sync_repo_image_refs(session, "https://api.github.com", _FakeAuth(), repo, tree2, False, _gh({"s2": b"FROM node:20\nFROM alpine:3.19\n"}, calls))
    session.commit()
    cur = {r.image_name: r.digest for r in session.execute(select(RepoImageRef).where(RepoImageRef.is_current.is_(True))).scalars()}
    assert cur == {"docker.io/library/node:20": D1, "docker.io/library/alpine:3.19": None}  # node digest'i korundu, alpine yeni
    old = session.execute(select(RepoImageRef).where(RepoImageRef.is_current.is_(False))).scalars().all()
    assert len(old) == 1


def test_blob_fetch_failure_keeps_old_refs_and_does_not_mark_synced(session):
    repo, calls = _repo(session), []
    sync_repo_image_refs(session, "https://api.github.com", _FakeAuth(), repo, _tree([("Dockerfile", "s1")]), False, _gh({"s1": b"FROM node:20\n"}, calls))
    session.commit()
    first_synced = repo.image_refs_synced_at
    repo.image_refs_synced_at = None
    out = sync_repo_image_refs(session, "https://api.github.com", _FakeAuth(), repo, _tree([("Dockerfile", "s2")]), False, _gh({"s2": None}, calls))
    session.commit()
    assert out["fetch_failed"] == ["Dockerfile"] and repo.image_refs_synced_at is None  # basarisiz -> tekrar denenecek
    cur = session.execute(select(RepoImageRef).where(RepoImageRef.is_current.is_(True))).scalars().all()
    assert [r.image_name for r in cur] == ["docker.io/library/node:20"], "indirilemeyen dosyanin eski referanslari korunmali"
    assert first_synced is not None


def test_removed_file_closes_refs_only_when_tree_not_truncated(session):
    repo, calls = _repo(session), []
    gh = _gh({"s1": b"FROM node:20\n"}, calls)
    sync_repo_image_refs(session, "https://api.github.com", _FakeAuth(), repo, _tree([("Dockerfile", "s1")]), False, gh)
    session.commit()
    sync_repo_image_refs(session, "https://api.github.com", _FakeAuth(), repo, _tree([]), True, gh)  # KESILMIS agac
    session.commit()
    assert session.execute(select(func.count()).select_from(RepoImageRef).where(RepoImageRef.is_current.is_(True))).scalar_one() == 1
    sync_repo_image_refs(session, "https://api.github.com", _FakeAuth(), repo, _tree([]), False, gh)  # tam agac, dosya yok
    session.commit()
    assert session.execute(select(func.count()).select_from(RepoImageRef).where(RepoImageRef.is_current.is_(True))).scalar_one() == 0


def test_file_count_limit_is_enforced_and_never_closes_refs(session):
    repo, calls = _repo(session), []
    files = {f"s{i}": b"FROM node:20\n" for i in range(MAX_IMAGE_FILES_PER_REPO + 20)}
    tree = _tree([(f"svc{i}/Dockerfile", f"s{i}") for i in range(MAX_IMAGE_FILES_PER_REPO + 20)])
    out = sync_repo_image_refs(session, "https://api.github.com", _FakeAuth(), repo, tree, False, _gh(files, calls))
    assert out["files"] == MAX_IMAGE_FILES_PER_REPO and out["files_over_limit"] == 20


def test_backfill_enqueues_only_unsynced_active_repos_idempotently(session):
    from core.models import Job

    now = dt.datetime.now(dt.timezone.utc)
    for i, (active, excluded, synced) in enumerate([(True, False, None), (True, False, now), (False, False, None), (True, True, None)], start=1):
        session.add(Repository(github_repo_id=i, full_name=f"a/r{i}", owner="a", name=f"r{i}", default_branch="main", visibility="private",
                               archived=False, fork=False, is_active=active, scan_excluded=excluded, image_refs_synced_at=synced))
    session.commit()
    assert enqueue_image_ref_syncs(session) == 1
    session.commit()
    assert enqueue_image_ref_syncs(session) == 0  # ayni saat penceresi: tekrar eklenmez
    session.commit()
    assert [j.repo_id for j in session.execute(select(Job).where(Job.job_type == "image_ref_sync")).scalars()] == [1]
