"""A2 (D3), ISTEGE BAGLI ve VARSAYILAN KAPALI: admin onayli `docker save` arsivini envantere cevirir.

Imaj dongusu ICINDE calisir (staging tek slotlu; ayri surec kullanamaz). Kosul: `HOST_IMAGE_SAVE_ENABLED`,
container kaydinda `import_approved_by` (tools/import_image_archive.py) ve `<import_dir>/<hex>.tar`.

Arsiv GUVENILMEYENdir: acilmaz (extract YOK); uye adlari/turleri/boyutlari sinirlanir ve icerigin
calisan imajin ID'sine ait oldugu hash zinciriyle dogrulanir:
  * classic store: `manifest.json`un gosterdigi config'in sha256'si == imaj ID;
  * containerd store: imaj ID'li OCI index/manifest -> config digest == `manifest.json` config'i.
Trivy analizi worker'da (agsiz) yapilir; arsiv sonuc ne olursa olsun silinir."""

from __future__ import annotations

import hashlib
import json
import logging
import shutil
import tarfile
from pathlib import Path, PurePosixPath
from typing import Any, Dict, List, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from core.db import session_scope
from core.models import AuditLog, Image, ImageInstance
from core.worker_protocol import WorkerJob
from orchestrator.fsperm import make_world_readable
from orchestrator.images import ImageCfg, store_inventory
from orchestrator.worker_runner import run_worker_job

LOG = logging.getLogger(__name__)

MAX_MEMBERS = 100_000
MAX_JSON_BYTES = 4 * 1024 * 1024


class ArchiveError(ValueError):
    pass


def _members(tar: tarfile.TarFile, max_bytes: int) -> Dict[str, tarfile.TarInfo]:
    out: Dict[str, tarfile.TarInfo] = {}
    total = count = 0
    for member in tar:
        count += 1
        if count > MAX_MEMBERS:
            raise ArchiveError("too_many_members")
        path = PurePosixPath(member.name)
        if path.is_absolute() or ".." in path.parts:
            raise ArchiveError("unsafe_member_path")
        if not (member.isreg() or member.isdir() or member.issym() or member.islnk()):
            raise ArchiveError("unsafe_member_type")  # aygit, fifo ...
        total += max(member.size, 0)
        if total > max_bytes:
            raise ArchiveError("too_large")
        name = str(path)
        if name in out:
            raise ArchiveError("duplicate_member")  # okuyucudan okuyucuya farkli icerik gorulmesin
        out[name] = member
    return out


def _read(tar: tarfile.TarFile, members: Dict[str, tarfile.TarInfo], name: str) -> bytes:
    member = members.get(str(PurePosixPath(name)))
    if member is None or not member.isreg() or member.size > MAX_JSON_BYTES:
        raise ArchiveError("missing_or_oversized_metadata")
    handle = tar.extractfile(member)
    if handle is None:
        raise ArchiveError("missing_or_oversized_metadata")
    return handle.read(MAX_JSON_BYTES + 1)


def _json(raw: bytes) -> Any:
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ArchiveError("bad_metadata_json") from exc


def _blob(tar: tarfile.TarFile, members: Dict[str, tarfile.TarInfo], digest: str) -> Optional[bytes]:
    algo, _, hex_part = str(digest).partition(":")
    if algo != "sha256" or len(hex_part) != 64 or f"blobs/sha256/{hex_part}" not in members:
        return None
    raw = _read(tar, members, f"blobs/sha256/{hex_part}")
    if hashlib.sha256(raw).hexdigest() != hex_part:
        raise ArchiveError("blob_hash_mismatch")
    return raw


def _config_digests(tar: tarfile.TarFile, members: Dict[str, tarfile.TarInfo], digest: str, depth: int = 0) -> List[str]:
    """OCI index/manifest zincirinde (arsivde bulunan blob'lar) gorulen config digest'leri."""
    raw = _blob(tar, members, digest)
    if raw is None or depth > 3:
        return []
    doc = _json(raw)
    if not isinstance(doc, dict):
        return []
    config = doc.get("config")
    if isinstance(config, dict) and isinstance(config.get("digest"), str):
        return [config["digest"]]
    out: List[str] = []
    for child in (doc.get("manifests") or [])[:64]:
        if isinstance(child, dict):
            out += _config_digests(tar, members, child.get("digest", ""), depth + 1)
    return out


def inspect_archive(path: Path, image_id: str, max_bytes: int) -> None:
    """Gecersiz/uyusmayan arsivde ArchiveError."""
    if path.is_symlink() or not path.is_file():
        raise ArchiveError("not_a_regular_file")
    if path.stat().st_size > max_bytes:
        raise ArchiveError("too_large")
    try:
        with tarfile.open(path, "r:") as tar:  # sikistirilmis arsiv kabul edilmez (`docker save` duz tar)
            members = _members(tar, max_bytes)
            manifest = _json(_read(tar, members, "manifest.json"))
            if not (isinstance(manifest, list) and len(manifest) == 1 and isinstance(manifest[0], dict)):
                raise ArchiveError("expected_single_image")
            config_name = manifest[0].get("Config")
            if not isinstance(config_name, str):
                raise ArchiveError("config_missing")
            config_digest = "sha256:" + hashlib.sha256(_read(tar, members, config_name)).hexdigest()
            if config_digest != image_id and config_digest not in _config_digests(tar, members, image_id):
                raise ArchiveError("image_id_mismatch")
    except (tarfile.TarError, EOFError, OSError) as exc:
        raise ArchiveError("unreadable_archive") from exc


def _audit(session: Session, action: str, instance: ImageInstance, detail: Dict[str, Any]) -> None:
    session.add(AuditLog(
        actor_user_id=None, actor_username="orchestrator", action=action, target_type="host", target_id=str(instance.host_id),
        detail={"image_id": instance.image_id, "approved_by": instance.import_approved_by, **detail},
    ))


def import_one(session: Session, cfg: ImageCfg, instance: ImageInstance, run_job: Any = run_worker_job) -> str:
    """Donen: 'imported' | 'waiting' (arsiv henuz yok) | 'failed'."""
    image_id = instance.image_id
    hex_id = image_id.split(":", 1)[-1]
    if len(hex_id) != 64 or any(c not in "0123456789abcdef" for c in hex_id):
        instance.import_approved_by = None
        return "failed"
    source = cfg.import_dir / f"{hex_id}.tar"
    if not source.exists():
        return "waiting"
    cfg.store_dir.mkdir(parents=True, exist_ok=True)
    staged = cfg.store_dir / f"{hex_id}.tar"
    error = None
    try:
        inspect_archive(source, image_id, cfg.import_max_bytes)
        if shutil.disk_usage(cfg.store_dir).free < max(cfg.min_free_bytes, source.stat().st_size):
            return "waiting"
        shutil.copyfile(source, staged)
        inspect_archive(staged, image_id, cfg.import_max_bytes)  # worker'in gorecegi kopya dogrulanir
        make_world_readable(cfg.store_dir)
        result = run_job(
            cfg.staging_dir, WorkerJob(job_id=hex_id[:16], job_kind="trivy_archive_sbom", image_dir=hex_id), None,
            cfg.scan_timeout + 30,
        )
        if result.exit_code != 0:
            raise ArchiveError(f"sbom_failed: exit={result.exit_code} {result.stderr_tail[-150:]}")
        existing = session.get(Image, image_id)
        image = existing or Image(digest=image_id, status="pending")
        store_inventory(image, result.stdout, "archive")  # gecersiz SBOM'da hicbir sey degismeden ValueError
        image.size_bytes = source.stat().st_size
        if existing is None:
            session.add(image)
    except (ArchiveError, ValueError, RuntimeError, OSError) as exc:
        error = str(exc)[:200]
    finally:
        staged.unlink(missing_ok=True)
    source.unlink(missing_ok=True)  # basarili ya da degil: arsiv saklanmaz
    if error is not None:
        LOG.warning("Imaj arsivi ice aktarilamadi: host_id=%s neden=%s", instance.host_id, error)
        _audit(session, "host_image_import_failed", instance, {"error": error})
        instance.import_approved_by = None
        return "failed"
    _audit(session, "host_image_imported", instance, {})
    instance.platform_digest, instance.import_approved_by = image_id, None
    return "imported"


def process_imports(cfg: ImageCfg, run_job: Any = run_worker_job) -> Dict[str, int]:
    stats = {"imported": 0, "waiting": 0, "failed": 0}
    with session_scope() as session:
        pending = session.execute(
            select(ImageInstance.id).where(
                ImageInstance.import_approved_by.is_not(None), ImageInstance.running.is_(True),
                ImageInstance.platform_digest.is_(None),
            ).order_by(ImageInstance.id)
        ).scalars().all()
    for instance_id in pending:
        with session_scope() as session:
            instance = session.get(ImageInstance, instance_id)
            if instance is None or instance.platform_digest is not None or instance.import_approved_by is None:
                continue  # ayni imaj bu turda baska kayitla ice aktarildi
            outcome = import_one(session, cfg, instance, run_job)
            stats[outcome] += 1
            if outcome == "imported":
                for other in session.execute(
                    select(ImageInstance).where(
                        ImageInstance.host_id == instance.host_id, ImageInstance.image_id == instance.image_id,
                        ImageInstance.platform_digest.is_(None))
                ).scalars():
                    other.platform_digest, other.import_approved_by = instance.image_id, None
    return stats
