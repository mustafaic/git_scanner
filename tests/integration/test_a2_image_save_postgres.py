"""A2 (D3): istege bagli `docker save` yolu -- varsayilan kapali, admin onayli, arsiv guvenilmeyen girdi."""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import os
import stat
import sys
import tarfile
from pathlib import Path

import pytest
from sqlalchemy import create_engine, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

ROOT = Path(__file__).resolve().parents[2]
DATABASE_URL = os.environ.get("DATABASE_URL")
pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="DATABASE_URL ayarli degil (gercek Postgres gerekir)")

from core.config import load_settings  # noqa: E402
from core.db import init_engine  # noqa: E402
from core.models import AuditLog, Host, Image, ImageInstance, User  # noqa: E402
from core.worker_protocol import WorkerResult  # noqa: E402
from executor import image_save  # noqa: E402
from executor.ssh import SshTarget  # noqa: E402
from orchestrator.image_import import ArchiveError, inspect_archive, process_imports  # noqa: E402
from orchestrator.images import ImageCfg  # noqa: E402
from tools.import_image_archive import ApprovalError, approve  # noqa: E402

SBOM = json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": [
    {"type": "library", "name": "musl", "version": "1", "purl": "pkg:apk/alpine/musl@1"}]}).encode()


def _sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _tar(path: Path, entries, mode="w") -> Path:
    with tarfile.open(path, mode) as tar:
        for entry in entries:
            if isinstance(entry, tarfile.TarInfo):
                tar.addfile(entry)
                continue
            name, data = entry
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return path


CONFIG = b'{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}'
CONFIG_ID = _sha(CONFIG)


def _classic(config=CONFIG):
    name = _sha(config).split(":")[1] + ".json"
    return [(name, config), ("manifest.json", json.dumps([{"Config": name, "Layers": []}]).encode())]


def _containerd(config=CONFIG):
    """containerd store: imaj ID = index digest; manifest.json ayni config'i gosterir."""
    manifest = json.dumps({"config": {"digest": _sha(config)}, "layers": []}).encode()
    index = json.dumps({"manifests": [{"digest": _sha(manifest)}, {"digest": "sha256:" + "f" * 64}]}).encode()
    blob = lambda d: f"blobs/sha256/{_sha(d).split(':')[1]}"  # noqa: E731
    return _sha(index), [
        (blob(config), config), (blob(manifest), manifest), (blob(index), index),
        ("manifest.json", json.dumps([{"Config": blob(config), "Layers": []}]).encode()),
    ]


# --- arsiv dogrulama --------------------------------------------------------------------------------


def test_classic_and_containerd_archives_are_bound_to_the_image_id(tmp_path):
    inspect_archive(_tar(tmp_path / "a.tar", _classic()), CONFIG_ID, 10**6)
    image_id, entries = _containerd()
    inspect_archive(_tar(tmp_path / "b.tar", entries), image_id, 10**6)


def _link(name, target, kind):
    info = tarfile.TarInfo(name)
    info.type, info.linkname = kind, target
    return info


@pytest.mark.parametrize("extra,reason", [
    ([("../kacis", b"x")], "unsafe_member_path"),
    ([("/etc/passwd", b"x")], "unsafe_member_path"),
    ([("a/../../b", b"x")], "unsafe_member_path"),
    ([_link("aygit", "", tarfile.CHRTYPE)], "unsafe_member_type"),
    ([_link("boru", "", tarfile.FIFOTYPE)], "unsafe_member_type"),
    ([("manifest.json", b"[]")], "duplicate_member"),
])
def test_hostile_members_are_rejected(tmp_path, extra, reason):
    with pytest.raises(ArchiveError, match=reason):
        inspect_archive(_tar(tmp_path / "a.tar", _classic() + extra), CONFIG_ID, 10**6)


def test_symlinked_metadata_is_not_followed(tmp_path):
    name = CONFIG_ID.split(":")[1] + ".json"
    entries = [("real", CONFIG), _link(name, "real", tarfile.SYMTYPE),
               ("manifest.json", json.dumps([{"Config": name}]).encode())]
    with pytest.raises(ArchiveError, match="missing_or_oversized_metadata"):
        inspect_archive(_tar(tmp_path / "a.tar", entries), CONFIG_ID, 10**6)


def test_other_invalid_archives(tmp_path):
    other = b'{"os":"linux"}'
    cases = [
        (_classic(other), CONFIG_ID, 10**6, "image_id_mismatch"),
        (_containerd(other)[1], _containerd()[0], 10**6, "image_id_mismatch"),
        ([("manifest.json", b"[{},{}]")], CONFIG_ID, 10**6, "expected_single_image"),
        ([("manifest.json", b"{oops")], CONFIG_ID, 10**6, "bad_metadata_json"),
        ([("manifest.json", b'[{"Config": 5}]')], CONFIG_ID, 10**6, "config_missing"),
        ([("x", b"y")], CONFIG_ID, 10**6, "missing_or_oversized_metadata"),
        (_classic() + [("big", b"0" * 5000)], CONFIG_ID, 4000, "too_large"),
    ]
    for i, (entries, image_id, limit, reason) in enumerate(cases):
        with pytest.raises(ArchiveError, match=reason):
            inspect_archive(_tar(tmp_path / f"{i}.tar", entries), image_id, limit)
    image_id, entries = _containerd()
    name = f"blobs/sha256/{image_id.split(':')[1]}"
    tampered = [(n, d + b" " if n == name else d) for n, d in entries]
    with pytest.raises(ArchiveError, match="blob_hash_mismatch"):
        inspect_archive(_tar(tmp_path / "t.tar", tampered), image_id, 10**6)
    with pytest.raises(ArchiveError, match="unreadable_archive"):
        inspect_archive(_tar(tmp_path / "z.tar", _classic(), mode="w:gz"), CONFIG_ID, 10**6)
    (tmp_path / "junk.tar").write_bytes(b"junk" * 300)
    with pytest.raises(ArchiveError, match="unreadable_archive"):
        inspect_archive(tmp_path / "junk.tar", CONFIG_ID, 10**6)


# --- onay + ice aktarma -----------------------------------------------------------------------------


@pytest.fixture()
def session():
    eng = create_engine(DATABASE_URL, future=True)
    with eng.begin() as conn:
        for t in ("image_finding_events", "image_findings", "images", "image_instances", "hosts"):
            conn.execute(text(f"DELETE FROM {t}"))
        conn.execute(text("DELETE FROM audit_log WHERE action LIKE 'host_image_%'"))
        conn.execute(text("DELETE FROM users WHERE username LIKE 'a2s-%'"))
    init_engine(DATABASE_URL)
    s = sessionmaker(bind=eng, expire_on_commit=False, future=True)()
    for name, role in (("a2s-admin", "admin"), ("a2s-viewer", "viewer")):
        s.add(User(username=name, password_hash="x", role=role, is_active=True))
    host = Host(hostname="build-1", ip="10.0.0.9", ssh_port=22, ssh_user="secscanner", credential_ref="prod-web",
                host_key="k", host_key_fingerprint="SHA256:x", environment="prod")
    s.add(host)
    s.commit()
    for name in ("worker-a", "worker-b"):
        s.add(ImageInstance(host_id=host.id, container_name=name, runtime="docker", image_ref="yerel:1", image_id=CONFIG_ID,
                            origin="local_build", repo_digests=[], running=True))
    s.commit()
    yield s
    s.close()
    eng.dispose()


def _instances(session):
    session.expire_all()
    return session.execute(select(ImageInstance).order_by(ImageInstance.container_name)).scalars().all()


def _actions(session):
    return sorted(a for a in session.execute(select(AuditLog.action).where(AuditLog.action.like("host_image_%"))).scalars())


@pytest.mark.parametrize("enabled,host,image,user,reason", [
    (False, "build-1", CONFIG_ID, "a2s-admin", "image_save_disabled"),
    (True, "build-1", CONFIG_ID, "a2s-viewer", "approver_must_be_active_admin"),
    (True, "build-1", CONFIG_ID, "yok", "approver_must_be_active_admin"),
    (True, "yok", CONFIG_ID, "a2s-admin", "unknown_or_disabled_host"),
    (True, "build-1", "sha256:" + "0" * 64, "a2s-admin", "image_not_running_on_host"),
])
def test_approval_is_refused(session, enabled, host, image, user, reason):
    with pytest.raises(ApprovalError, match=reason):
        approve(session, enabled, host, image, user)
    assert all(r.import_approved_by is None for r in _instances(session))


def _cfg(tmp_path):
    (tmp_path / "import").mkdir()
    return ImageCfg(staging_dir=tmp_path / "stg", store_dir=tmp_path / "store", db_root=tmp_path / "db", min_free_bytes=1,
                    import_enabled=True, import_dir=tmp_path / "import", import_max_bytes=10**6)


def _worker(result, seen):
    def run(staging_dir, job, input_content=None, timeout_seconds=120):
        seen.append((job.job_kind, (Path(staging_dir).parent / "store" / f"{job.image_dir}.tar").is_file()))
        return result

    return run


def test_import_happy_path_binds_the_inventory_to_the_instances(session, tmp_path):
    cfg, seen = _cfg(tmp_path), []
    assert approve(session, True, "build-1", CONFIG_ID, "a2s-admin") == 2
    session.commit()
    assert process_imports(cfg, _worker(WorkerResult(0, SBOM, ""), seen)) == {"imported": 0, "waiting": 2, "failed": 0}
    archive = _tar(cfg.import_dir / f"{CONFIG_ID.split(':')[1]}.tar", _classic())
    assert process_imports(cfg, _worker(WorkerResult(0, SBOM, ""), seen)) == {"imported": 1, "waiting": 0, "failed": 0}
    assert seen == [("trivy_archive_sbom", True)]
    assert not archive.exists() and not list(cfg.store_dir.iterdir()), "arsiv envanterden sonra silinir"
    assert [(r.platform_digest, r.import_approved_by) for r in _instances(session)] == [(CONFIG_ID, None)] * 2
    image = session.get(Image, CONFIG_ID)
    assert (image.status, image.acquired_via, image.component_count) == ("ready", "archive", 1)
    assert _actions(session) == ["host_image_import_approved", "host_image_imported"]
    with pytest.raises(ApprovalError, match="image_already_assessable"):
        approve(session, True, "build-1", CONFIG_ID, "a2s-admin")


@pytest.mark.parametrize("entries,result", [
    (_classic(b'{"os":"baska"}'), WorkerResult(0, SBOM, "")),
    (_classic(), WorkerResult(1, b"", "trivy hata")),
    (_classic(), WorkerResult(0, b"bozuk", "")),
])
def test_failed_import_deletes_archive_clears_approval_and_stores_nothing(session, tmp_path, entries, result):
    cfg = _cfg(tmp_path)
    approve(session, True, "build-1", CONFIG_ID, "a2s-admin")
    session.commit()
    archive = _tar(cfg.import_dir / f"{CONFIG_ID.split(':')[1]}.tar", entries)
    stats = process_imports(cfg, _worker(result, []))
    assert stats["imported"] == 0 and stats["failed"] >= 1
    assert not archive.exists() and session.get(Image, CONFIG_ID) is None
    assert all(r.platform_digest is None for r in _instances(session))
    assert "host_image_import_failed" in _actions(session)


def test_archive_without_approval_is_ignored(session, tmp_path):
    cfg = _cfg(tmp_path)
    archive = _tar(cfg.import_dir / f"{CONFIG_ID.split(':')[1]}.tar", _classic())
    assert process_imports(cfg, _worker(WorkerResult(0, SBOM, ""), [])) == {"imported": 0, "waiting": 0, "failed": 0}
    assert archive.exists() and session.get(Image, CONFIG_ID) is None


# --- executor tarafi ---------------------------------------------------------------------------------


def _fake_ssh(tmp_path: Path, body: str) -> str:
    script = tmp_path / "fake-ssh"
    script.write_text("#!/bin/sh\n" + body + "\n", encoding="ascii")
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return str(script)


def _key_material(tmp_path):
    keys = tmp_path / "keys"
    keys.mkdir()
    (keys / "prod-save").write_text("anahtar")
    blob = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
    return keys, SshTarget(1, "10.0.0.9", 22, "secscanner", "prod-save", f"ssh-ed25519 {blob}", "prod")


def _fetch(tmp_path, body, max_bytes=10**6, image_id=CONFIG_ID, **kw):
    keys, target = _key_material(tmp_path)
    dest = tmp_path / "out"
    dest.mkdir()
    result = asyncio.run(image_save.fetch_image(
        target, str(keys), image_id, dest, max_bytes, 20, ssh_binary=_fake_ssh(tmp_path, body), **kw))
    return result, dest


# 257 bayt dolgu + "ustar" imzasi + ardindan stdin'den gelen imaj ID'si
FAKE_TAR = 'printf "%0257d" 0; printf "ustar"'


def test_fetch_sends_image_id_on_stdin_and_streams_to_file(tmp_path):
    result, dest = _fetch(tmp_path, 'read -r wanted; ' + FAKE_TAR + '; printf "%s" "$wanted"')
    assert result.ok and result.stdout == b""
    assert (dest / f"{CONFIG_ID.split(':')[1]}.tar").read_bytes() == b"0" * 257 + b"ustar" + CONFIG_ID.encode()
    assert not list(dest.glob("*.part"))


@pytest.mark.parametrize("body,limit,error", [
    ("head -c 200000 /dev/zero", 1000, "output_too_large"),
    ("printf yarim; exit 65", 10**6, "remote_command_failed"),
    ("exit 0", 10**6, "empty_output"),
    ("echo SCANNER-COLLECT 2", 10**6, "not_an_archive"),
])
def test_fetch_failures_leave_no_partial_file(tmp_path, body, limit, error):
    result, dest = _fetch(tmp_path, body, max_bytes=limit)
    assert (result.ok, result.error) == (False, error) and list(dest.iterdir()) == []


@pytest.mark.parametrize("bad", ["sha256:abc", "--help", "sha256:" + "a" * 64 + ";id", "../" + "a" * 64])
def test_fetch_rejects_bad_image_id_without_connecting(tmp_path, bad):
    result, dest = _fetch(tmp_path, "touch " + str(tmp_path / "calisti"), image_id=bad)
    assert result.error == "invalid_image_id" and not (tmp_path / "calisti").exists()


@pytest.mark.parametrize("enabled,killed,error,audited", [
    (False, False, "image_save_disabled", []), (True, True, "kill_switch", []),
])
def test_run_refuses_when_disabled_or_killed(enabled, killed, error, audited):
    cfg = load_settings()
    cfg.host_image_save_enabled = enabled
    args = image_save.parse_args(["--ip", "10.0.0.9", "--environment", "prod", "--credential-ref", "prod-save",
                                  "--host-key", "k", "--image-id", CONFIG_ID])
    records = []
    result = asyncio.run(image_save.run(args, cfg, kill=lambda: killed, record=lambda *a: records.append(a)))
    assert result.error == error and records == audited


def test_run_audits_start_and_result(tmp_path):
    keys, target = _key_material(tmp_path)
    cfg = load_settings()
    cfg.host_image_save_enabled, cfg.executor_key_dir, cfg.image_import_dir = True, str(keys), str(tmp_path)
    cfg.image_save_max_bytes, cfg.executor_ssh_proxy = 10**6, ""
    args = image_save.parse_args(["--ip", "10.0.0.9", "--environment", "prod", "--credential-ref", "prod-save",
                                  "--host-key", target.host_key, "--image-id", CONFIG_ID])
    records = []
    result = asyncio.run(image_save.run(
        args, cfg, kill=lambda: False, record=lambda *a: records.append(a), ssh_binary=_fake_ssh(tmp_path, FAKE_TAR)))
    assert result.ok and [r[1] for r in records] == ["host_image_save_start", "host_image_save_result"]
    assert records[1][2]["ok"] is True


def test_restricted_role_can_only_write_the_two_save_audit_actions(session):
    ok = text("SELECT executor_save_audit('host_image_save_start', '10.0.0.9', '{}'::jsonb)")
    session.execute(text("SET ROLE secscan_executor"))
    session.execute(ok)
    session.commit()
    for statement in (
        "SELECT executor_save_audit('login_success', '10.0.0.9', '{}'::jsonb)",
        "SELECT executor_save_audit('host_image_save_start', '10.0.0.9', '[1]'::jsonb)",
        "SELECT * FROM image_instances",
    ):
        session.execute(text("SET ROLE secscan_executor"))
        with pytest.raises(DBAPIError):
            session.execute(text(statement))
        session.rollback()
    session.execute(text("RESET ROLE"))
    assert _actions(session) == ["host_image_save_start"]


# --- kurulum dosyalari ------------------------------------------------------------------------------


def test_image_save_is_off_by_default_everywhere():
    assert load_settings().host_image_save_enabled is False and load_settings().host_image_scan_enabled is False
    base = (ROOT / "deploy" / "docker-compose.yml").read_text(encoding="utf-8")
    assert "image_import" not in base and "HOST_IMAGE_SAVE_ENABLED" not in base
    install = (ROOT / "deploy" / "host-collector" / "install.sh").read_text(encoding="utf-8")
    assert "WITH_SAVE=0" in install


def test_save_wrapper_runs_only_image_save_with_priority_limits():
    path = ROOT / "deploy" / "host-collector" / "secscan-docker-save"
    assert b"\r" not in path.read_bytes()
    code = "\n".join(line for line in path.read_text().splitlines() if not line.lstrip().startswith("#"))
    assert 'exec $IONICE nice -n 19 timeout "$SAVE_TIMEOUT" "$RT" image save "$wanted"' in code
    for forbidden in (" run --", " pull", " stop", " restart", " rm ", " build", " load", "KILL", "{{json .}}", ".Config.Env", " > /", ">>", "mktemp"):
        assert forbidden not in code, forbidden
