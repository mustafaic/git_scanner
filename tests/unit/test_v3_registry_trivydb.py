"""V3-2: registry (crane) sarmalayicisi + Trivy DB mirror -- sahte ikililerle (ag yok).
Gercek crane/Trivy ile dogrulama: docs/VERIFIED_FACTS.md V3-2 satirlari ve E2E betigi."""

import datetime as dt
import json
import os
import stat
import textwrap
from pathlib import Path

import pytest

from orchestrator import registry as reg
from orchestrator.registry import RegistryError
from orchestrator.trivy_db import current_db, db_is_fresh, sync_trivy_db

H = lambda c: "sha256:" + c * 64  # noqa: E731


# --- allowlist / referans dogrulama ------------------------------------------------

def test_allowlist_blocks_unknown_registries_without_any_call(monkeypatch):
    called = []
    monkeypatch.setattr(reg, "_run_crane", lambda *a, **k: called.append(a) or b"")
    with pytest.raises(RegistryError) as e:
        reg.resolve_digest("evil.example.com/x:1", ["docker.io"])
    assert e.value.code == reg.ERR_NOT_ALLOWED and not called
    for hostile in ("169.254.169.254/latest:1", "localhost:5000/x:1", "10.0.0.5/x:1"):
        with pytest.raises(RegistryError) as e:
            reg.resolve_digest(hostile, ["docker.io"])
        assert e.value.code == reg.ERR_NOT_ALLOWED
    assert not called


def test_allowlist_explicit_entries_and_docker_hub_alias(monkeypatch):
    monkeypatch.setattr(reg, "_run_crane", lambda args, *a, **k: (H("a") + "\n").encode())
    assert reg.resolve_digest("debian:12", ["index.docker.io"]) == H("a")  # docker.io == index.docker.io
    assert reg.resolve_digest("registry.corp:5000/team/app:1", ["REGISTRY.CORP:5000"]) == H("a")
    assert reg.parse_allowlist(" docker.io , GHCR.io,,") == ["docker.io", "ghcr.io"]


def test_pinned_digest_needs_no_network(monkeypatch):
    monkeypatch.setattr(reg, "_run_crane", lambda *a, **k: pytest.fail("ag cagrisi yapilmamali"))
    assert reg.resolve_digest("debian@sha256:" + "b" * 64, ["docker.io"]) == H("b")


@pytest.mark.parametrize("bad", ["--insecure", "-x", "a b", "x;y", "$(id)", "../x", ""])
def test_hostile_reference_never_reaches_crane(monkeypatch, bad):
    monkeypatch.setattr(reg, "_run_crane", lambda *a, **k: pytest.fail("crane cagrilmamali"))
    with pytest.raises(RegistryError):
        reg.resolve_digest(bad, ["docker.io"])


def test_unexpected_crane_output_rejected(monkeypatch):
    monkeypatch.setattr(reg, "_run_crane", lambda *a, **k: b"<html>captive portal</html>")
    with pytest.raises(RegistryError) as e:
        reg.resolve_digest("debian:12", ["docker.io"])
    assert e.value.code == reg.ERR_BAD_MANIFEST


# --- crane hata siniflandirma + retry ----------------------------------------------

def _fake_bin(tmp_path, body):
    p = tmp_path / "crane"
    p.write_text("#!/bin/sh\n" + textwrap.dedent(body))
    p.chmod(p.stat().st_mode | stat.S_IEXEC)
    return str(p)


@pytest.mark.parametrize(
    "stderr,code",
    [
        ("Error: MANIFEST_UNKNOWN: manifest unknown", reg.ERR_NOT_FOUND),
        ("GET https://x: NAME_UNKNOWN: repository name not known", reg.ERR_NOT_FOUND),
        ("UNAUTHORIZED: authentication required", reg.ERR_UNAUTHORIZED),
        ("denied: requested access to the resource is denied", reg.ERR_UNAUTHORIZED),
        ("read tcp: connection reset by peer", reg.ERR_TRANSIENT),
        ("", reg.ERR_TRANSIENT),
    ],
)
def test_stderr_classification(stderr, code):
    assert reg._classify_stderr(stderr) == code


def test_transient_errors_are_retried_with_backoff_then_succeed(tmp_path, monkeypatch):
    counter = tmp_path / "n"
    counter.write_text("0")
    monkeypatch.setattr(reg, "CRANE_BINARY", _fake_bin(tmp_path, f"""
        n=$(cat {counter}); n=$((n+1)); echo $n > {counter}
        if [ $n -lt 3 ]; then echo "connection reset by peer" >&2; exit 1; fi
        echo {H("c")}
    """))
    sleeps = []
    out = reg._run_crane(["digest", "x"], None, 10, sleeper=sleeps.append)
    assert out.decode().strip() == H("c") and sleeps == [2, 6]


def test_definitive_errors_are_not_retried(tmp_path, monkeypatch):
    counter = tmp_path / "n"
    counter.write_text("0")
    monkeypatch.setattr(reg, "CRANE_BINARY", _fake_bin(tmp_path, f"""
        n=$(cat {counter}); echo $((n+1)) > {counter}
        echo "MANIFEST_UNKNOWN: nope" >&2; exit 1
    """))
    with pytest.raises(RegistryError) as e:
        reg._run_crane(["digest", "x"], None, 10, sleeper=lambda s: pytest.fail("beklememeli"))
    assert e.value.code == reg.ERR_NOT_FOUND and counter.read_text().strip() == "1"


def test_exhausted_retries_raise_transient(tmp_path, monkeypatch):
    monkeypatch.setattr(reg, "CRANE_BINARY", _fake_bin(tmp_path, 'echo "i/o timeout" >&2; exit 1\n'))
    with pytest.raises(RegistryError) as e:
        reg._run_crane(["digest", "x"], None, 10, retries=2, sleeper=lambda s: None)
    assert e.value.code == reg.ERR_TRANSIENT


def test_crane_env_is_minimal_and_passes_docker_config_only_when_given(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "postgresql://secret")
    monkeypatch.setenv("GITHUB_APP_PRIVATE_KEY_PATH", "/run/secrets/key")
    env = reg._crane_env(None)
    assert "DATABASE_URL" not in env and "GITHUB_APP_PRIVATE_KEY_PATH" not in env and "DOCKER_CONFIG" not in env
    assert reg._crane_env("/run/secrets/registry")["DOCKER_CONFIG"] == "/run/secrets/registry"


# --- manifest limitleri (imaj bombasi) ------------------------------------------------

def _image_manifest(sizes):
    return json.dumps({"mediaType": "application/vnd.oci.image.manifest.v1+json", "layers": [{"size": s} for s in sizes]}).encode()


def _index(platforms):
    return json.dumps({"mediaType": "application/vnd.oci.image.index.v1+json", "manifests": [
        {"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": H(str(i)), "platform": {"os": o, "architecture": a}}
        for i, (o, a) in enumerate(platforms)]}).encode()


def test_evaluate_manifest_single_image_ok():
    info = reg.evaluate_manifest(_image_manifest([10, 20, 30]), None, "linux/amd64", 1000, 10)
    assert (info.layer_count, info.total_bytes) == (3, 60)


def test_evaluate_manifest_index_picks_platform_and_fetches_child():
    fetched = []

    def fetch(d):
        fetched.append(d)
        return _image_manifest([5, 5])

    info = reg.evaluate_manifest(_index([("linux", "arm64"), ("linux", "amd64")]), fetch, "linux/amd64", 1000, 10)
    assert fetched == [H("1")] and info.platform_digest == H("1") and info.total_bytes == 10


@pytest.mark.parametrize(
    "raw,code",
    [
        (_image_manifest([2000]), reg.ERR_TOO_LARGE),
        (_image_manifest([1] * 11), reg.ERR_TOO_MANY_LAYERS),
        (_image_manifest([]), reg.ERR_BAD_MANIFEST),
        (_image_manifest([-1]), reg.ERR_BAD_MANIFEST),
        (json.dumps({"layers": [{"size": True}]}).encode(), reg.ERR_BAD_MANIFEST),
        (json.dumps({"layers": [{"size": "5"}]}).encode(), reg.ERR_BAD_MANIFEST),
        (b"not json", reg.ERR_BAD_MANIFEST),
        (b"[]", reg.ERR_BAD_MANIFEST),
        (b"\xff", reg.ERR_BAD_MANIFEST),
        (b"x" * (5 * 1024 * 1024), reg.ERR_BAD_MANIFEST),
        (_index([("linux", "arm64")]), reg.ERR_PLATFORM),
        (_index([("windows", "amd64")]), reg.ERR_PLATFORM),
    ],
)
def test_evaluate_manifest_rejects(raw, code):
    with pytest.raises(RegistryError) as e:
        reg.evaluate_manifest(raw, lambda d: _image_manifest([1]), "linux/amd64", 1000, 10)
    assert e.value.code == code


# --- Trivy DB mirror --------------------------------------------------------------------

def _meta(updated: dt.datetime, nxt: dt.datetime):
    return json.dumps({"Version": 2, "UpdatedAt": updated.isoformat().replace("+00:00", "Z"),
                       "NextUpdate": nxt.isoformat().replace("+00:00", "Z"), "DownloadedAt": "2026-01-01T00:00:00Z"})


def _fake_trivy(tmp_path, updated, nxt, db_mb=60, exit_code=0, version=2):
    meta = json.loads(_meta(updated, nxt))
    meta["Version"] = version
    p = tmp_path / "trivy"
    p.write_text(textwrap.dedent(f"""\
        #!/bin/sh
        while [ $# -gt 0 ]; do if [ "$1" = "--cache-dir" ]; then d="$2"; fi; shift; done
        [ {exit_code} -ne 0 ] && echo "boom" >&2 && exit {exit_code}
        mkdir -p "$d/db"
        echo '{json.dumps(meta)}' > "$d/db/metadata.json"
        truncate -s {db_mb}M "$d/db/trivy.db"
    """))
    p.chmod(p.stat().st_mode | stat.S_IEXEC)
    return str(p)


NOW = dt.datetime.now(dt.timezone.utc)


def test_sync_publishes_versioned_dir_and_current_pointer(tmp_path):
    root = tmp_path / "db"
    res = sync_trivy_db(_fake_trivy(tmp_path, NOW - dt.timedelta(hours=1), NOW + dt.timedelta(hours=23)), root, min_free_bytes=1)
    assert res.succeeded and res.checksum and res.checksum != "skipped_up_to_date"
    info = current_db(root)
    assert info is not None and info.version.startswith("v-") and (root / info.version / "db" / "trivy.db").is_file()
    assert db_is_fresh(info, 3 * 3600) and not db_is_fresh(info, 60) and not db_is_fresh(None, 10**9)
    assert not list(root.glob(".dl-*"))  # gecici dizin kalmaz


def test_sync_skips_download_while_current_db_is_not_due(tmp_path):
    root = tmp_path / "db"
    trivy = _fake_trivy(tmp_path, NOW - dt.timedelta(hours=1), NOW + dt.timedelta(hours=23))
    assert sync_trivy_db(trivy, root, min_free_bytes=1).succeeded
    second = sync_trivy_db("/nonexistent/trivy", root, min_free_bytes=1)  # ikili CALISTIRILMAMALI
    assert second.succeeded and second.checksum == "skipped_up_to_date"


def test_failed_or_corrupt_download_never_touches_active_db(tmp_path):
    root = tmp_path / "db"
    good = _fake_trivy(tmp_path, NOW - dt.timedelta(hours=30), NOW - dt.timedelta(hours=6))  # vadesi gelmis
    assert sync_trivy_db(good, root, min_free_bytes=1).succeeded
    before = current_db(root)
    for kwargs, err in (({"exit_code": 3}, "trivy_exit_3"), ({"db_mb": 1}, "db_missing_or_truncated"), ({"version": 1}, "metadata_invalid")):
        sub = tmp_path / f"t{len(err)}"
        sub.mkdir(exist_ok=True)
        bad = _fake_trivy(sub, NOW, NOW + dt.timedelta(hours=24), **kwargs)
        res = sync_trivy_db(bad, root, min_free_bytes=1)
        assert not res.succeeded and err in res.error
        assert current_db(root).version == before.version  # aktif DB degismedi
    assert not list(root.glob(".dl-*"))


def test_insufficient_disk_blocks_download(tmp_path):
    res = sync_trivy_db(_fake_trivy(tmp_path, NOW, NOW + dt.timedelta(hours=24)), tmp_path / "db", min_free_bytes=10**18)
    assert not res.succeeded and "insufficient_disk" in res.error


def test_old_versions_pruned_keeping_two(tmp_path):
    root = tmp_path / "db"
    for i in range(4):
        updated = NOW - dt.timedelta(hours=100 - i * 10)
        sub = tmp_path / f"b{i}"
        sub.mkdir()
        assert sync_trivy_db(_fake_trivy(sub, updated, NOW - dt.timedelta(hours=1)), root, min_free_bytes=1).succeeded
    assert len([p for p in root.iterdir() if p.name.startswith("v-")]) == 2


@pytest.mark.parametrize("pointer", ["../etc", "v-1", "v-123456789/../../x", "", "v-123456789\n../x", "/abs"])
def test_current_pointer_rejects_traversal_and_garbage(tmp_path, pointer):
    root = tmp_path / "db"
    root.mkdir()
    (root / "CURRENT").write_text(pointer)
    assert current_db(root) is None


def test_current_db_requires_valid_metadata_and_db_file(tmp_path):
    root = tmp_path / "db"
    (root / "v-123456789" / "db").mkdir(parents=True)
    (root / "CURRENT").write_text("v-123456789")
    assert current_db(root) is None  # trivy.db yok
    (root / "v-123456789" / "db" / "trivy.db").write_bytes(b"x")
    assert current_db(root) is None  # metadata yok
    (root / "v-123456789" / "db" / "metadata.json").write_text("{bad")
    assert current_db(root) is None
    (root / "v-123456789" / "db" / "metadata.json").write_text(json.dumps({"Version": 2, "UpdatedAt": "2026-11-24T07:08:30.893544587Z"}))
    info = current_db(root)
    assert info is not None and info.updated_at.year == 2026
