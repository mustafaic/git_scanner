"""A1: calisan imaj ornekleri (kapatma guvenligi), registry ile kaynak dogrulama, kuru envanter raporu."""

from __future__ import annotations

import datetime as dt
import os
import sys
from pathlib import Path

import pytest
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

DATABASE_URL = os.environ.get("DATABASE_URL")
pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="DATABASE_URL ayarli degil (gercek Postgres gerekir)")

if DATABASE_URL:
    from core.host_collector import HostSnapshot, RunningContainer
    from core.models import Host, HostScan, ImageInstance
    from orchestrator import registry as registry_mod
    from orchestrator.host_images import check_origins, update_instances
    from orchestrator.registry import ManifestInfo, RegistryError, evaluate_manifest
    from tools.inventory_report import build_report

NOW = dt.datetime.now(dt.timezone.utc)
INDEX, PLATFORM, CONFIG = ("sha256:" + c * 64 for c in "123")
REG = "registry.corp.example:5000"
RD = f"{REG}/team/web@{INDEX}"


@pytest.fixture()
def session():
    eng = create_engine(DATABASE_URL, future=True)
    with eng.begin() as conn:
        for t in ("image_instances", "host_scans", "raw_collections", "collection_jobs", "hosts"):
            conn.execute(text(f"DELETE FROM {t}"))
    s = sessionmaker(bind=eng, expire_on_commit=False, future=True)()
    yield s
    s.close()
    eng.dispose()


def _host(session, name="web-1", **kw):
    h = Host(hostname=name, ip="10.0.0.5", ssh_port=22, ssh_user="secscanner", credential_ref="prod-web", host_key="k",
             host_key_fingerprint="SHA256:x", environment="prod", **kw)
    session.add(h)
    session.commit()
    return h


def _c(name="web", image_id=CONFIG, repo_digests=(RD,), hint=None, ref=f"{REG}/team/web:1"):
    return RunningContainer(name=name, image_ref=ref, image_id=image_id, digest_hint=hint,
                            repo_digests=None if repo_digests is None else list(repo_digests), os="linux", arch="amd64")


def _apply(session, host, containers, status="ok", trusted=True, runtime="docker"):
    snap = HostSnapshot("debian", "12", "", "6.1", "dpkg", collector_version=2, runtime=runtime, image_status=status,
                        containers=list(containers))
    update_instances(session, host, snap, trusted, dt.datetime.now(dt.timezone.utc))
    session.commit()


def _rows(session):
    session.expire_all()
    return {r.container_name: r for r in session.execute(select(ImageInstance)).scalars()}


# --- kapatma guvenligi ------------------------------------------------------------------------------


def test_only_a_complete_trusted_inventory_marks_containers_stopped(session):
    h = _host(session)
    _apply(session, h, [_c("a"), _c("b")])
    for status, trusted in (("partial", True), ("ok", False)):
        _apply(session, h, [_c("a")], status=status, trusted=trusted)
        assert _rows(session)["b"].running is True, (status, trusted)
    for status in ("no_docker_access", "error", "no_runtime", "not_applicable", "not_collected"):
        _apply(session, h, [], status=status)
        assert all(r.running for r in _rows(session).values()), status
    _apply(session, h, [], runtime="none", status="ok")
    assert all(r.running for r in _rows(session).values())
    _apply(session, h, [_c("a")])
    rows = _rows(session)
    assert rows["a"].running is True and rows["b"].running is False
    _apply(session, h, [_c("a"), _c("b")])
    assert _rows(session)["b"].running is True


def test_new_image_resets_origin_and_missing_image_info_keeps_previous(session):
    h = _host(session)
    _apply(session, h, [_c()])
    row = _rows(session)["web"]
    row.origin, row.platform_digest, row.size_bytes = "registry_verified", PLATFORM, 10
    session.commit()
    _apply(session, h, [_c(repo_digests=None)], status="partial")
    row = _rows(session)["web"]
    assert (row.origin, row.repo_digests, row.platform_digest) == ("registry_verified", [RD], PLATFORM)
    _apply(session, h, [_c(image_id="sha256:" + "9" * 64)])
    row = _rows(session)["web"]
    assert (row.origin, row.platform_digest, row.size_bytes) == ("pending", None, None)
    _apply(session, h, [_c("yeni", repo_digests=None)], status="partial")
    assert _rows(session)["yeni"].origin == "unknown"


# --- kaynak dogrulama -------------------------------------------------------------------------------


class FakeRegistry:
    def __init__(self, result=None):
        self.result = result or ManifestInfo(3, 4096, PLATFORM, CONFIG)
        self.calls = []

    def check_image_limits(self, base, digest, allowlist, platform, max_bytes, max_layers, docker_config_dir=None):
        self.calls.append((base, digest, platform))
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def _origin(session, containers, allowlist=(REG,), reg=None, limit=100):
    h = _host(session)
    _apply(session, h, containers)
    reg = reg or FakeRegistry()
    stats = check_origins(session, list(allowlist), limit, reg=reg)
    session.commit()
    return _rows(session), reg, stats


@pytest.mark.parametrize(
    "image_id,hint",
    [(CONFIG, None), (INDEX, PLATFORM), (CONFIG, INDEX)],
    ids=["classic-docker", "containerd-store", "podman"],
)
def test_verified_for_each_runtime_identity(session, image_id, hint):
    rows, reg, _ = _origin(session, [_c(image_id=image_id, hint=hint)])
    r = rows["web"]
    assert (r.origin, r.registry_repo, r.index_digest, r.platform_digest, r.config_digest, r.size_bytes) == (
        "registry_verified", f"{REG}/team/web", INDEX, PLATFORM, CONFIG, 4096)
    assert reg.calls == [(f"{REG}/team/web", INDEX, "linux/amd64")]


def test_single_platform_manifest_is_verified_without_index_digest(session):
    rows, _, _ = _origin(session, [_c()], reg=FakeRegistry(ManifestInfo(1, 5, "", CONFIG)))
    assert (rows["web"].origin, rows["web"].index_digest, rows["web"].platform_digest) == ("registry_verified", None, INDEX)


@pytest.mark.parametrize(
    "repo_digests,allowlist,expected",
    [
        ((), (REG,), "local_build"),
        (("localhost/db@" + INDEX,), (REG,), "local_build"),
        ((RD,), (), "registry_not_allowed"),
        (("internal-billing@" + INDEX,), (REG,), "registry_not_allowed"),  # kisa ad -> docker.io: SORULMAZ
    ],
)
def test_no_network_call_for_local_or_disallowed_images(session, repo_digests, allowlist, expected):
    rows, reg, _ = _origin(session, [_c(repo_digests=repo_digests)], allowlist=allowlist)
    assert rows["web"].origin == expected and reg.calls == []


@pytest.mark.parametrize(
    "result,expected",
    [
        (RegistryError("not_found"), "registry_not_found"), (RegistryError("unauthorized"), "registry_unverified"),
        (RegistryError("transient"), "pending"), (ManifestInfo(1, 1, "sha256:" + "7" * 64, "sha256:" + "8" * 64), "registry_unverified"),
    ] if DATABASE_URL else [],
)
def test_unverifiable_results_are_never_reported_as_verified(session, result, expected):
    rows, _, _ = _origin(session, [_c(image_id="sha256:" + "6" * 64)], reg=FakeRegistry(result))
    assert rows["web"].origin == expected and rows["web"].size_bytes is None


def test_allowlist_change_rechecks_and_limit_and_cache_bound_network_calls(session):
    h = _host(session)
    others = [_c(f"o{i}", image_id=CONFIG, repo_digests=(f"{REG}/team/o{i}@{INDEX}",)) for i in range(3)]
    _apply(session, h, [_c("a"), _c("b"), *others])
    reg = FakeRegistry()
    check_origins(session, [], 100, reg=reg)
    session.commit()
    assert {r.origin for r in _rows(session).values()} == {"registry_not_allowed"} and reg.calls == []
    check_origins(session, [REG], 2, reg=reg)
    session.commit()
    assert len(reg.calls) == 2
    check_origins(session, [REG], 100, reg=reg)
    session.commit()
    assert {r.origin for r in _rows(session).values()} == {"registry_verified"}
    assert len(reg.calls) == 4  # a+b ayni imaj: tek dogrulama


def test_manifest_evaluation_returns_config_digest():
    import json

    manifest = json.dumps({"config": {"digest": CONFIG}, "layers": [{"size": 7}]}).encode()
    assert evaluate_manifest(manifest, lambda d: b"", "linux/amd64", 10**9, 10).config_digest == CONFIG
    bad = json.dumps({"config": {"digest": "x"}, "layers": [{"size": 7}]}).encode()
    assert evaluate_manifest(bad, lambda d: b"", "linux/amd64", 10**9, 10).config_digest == ""


# --- rapor ------------------------------------------------------------------------------------------


def test_inventory_report_counts_images_and_escapes_untrusted_text(session):
    h = _host(session, "db-01", os_id="ubuntu", os_version_id="20.04", collector_version=1, runtime="docker",
              image_inventory_status="ok")
    never = _host(session, "never|<b>", last_collect_error="host_key_mismatch")
    session.add(HostScan(host_id=h.id, status="inventory", package_count=321, ignored_kernel_count=2, third_party_count=4,
                         raw_bytes=20480, details={"duration_ms": 1500}))
    session.commit()
    _apply(session, h, [_c("a"), _c("b"), _c("c", image_id="sha256:" + "5" * 64, repo_digests=())])
    rows = _rows(session)
    for name in ("a", "b"):
        rows[name].origin, rows[name].size_bytes = "registry_verified", 3 * 1048576
    rows["c"].origin = "local_build"
    session.commit()
    report = build_report(session, now=dt.datetime(2026, 12, 1, tzinfo=dt.timezone.utc))
    assert "| db-01 | prod | ubuntu 20.04 | eol (2025-05-29) | 1 | 321 | 2 | 4 | 1500 | 20.0 | - |" in report
    assert "| db-01 | docker | ok | 3 | 2 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 3.0 | 3.0 |" in report
    assert "Kayıtlı sunucu: 2 · envanteri alınan: 1 · alınamayan: 1" in report
    assert "<b>" not in report and "never|" not in report and "host_key_mismatch" in report and "Eski toplayıcı: 1" in report
    anonymous = build_report(session, anonymize=True)
    assert "db-01" not in anonymous and "never" not in anonymous and "host-01" in anonymous and never.id
