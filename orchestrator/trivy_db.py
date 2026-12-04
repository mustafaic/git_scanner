"""Trivy zafiyet DB'sinin mirror'i (V3-2 D4). SADECE orchestrator (internet var).

Worker DB'yi SALT-OKUNUR mount'tan kullanir ve HIC indirme yapmaz. DB (~1.8 GB)
SURUMLU dizinlere indirilir: `<root>/v-<epoch>/db/{trivy.db,metadata.json}`; `<root>/CURRENT`
dosyasi (atomik `os.replace`) aktif surum adini tutar. Is olusturulurken surum adi
job.json'a yazilir -> yeni DB gelirken calisan bir is yarim dosya GORMEZ.

Dogrulanan komut (Trivy 0.76.2): `trivy image --download-db-only --cache-dir <dir>`
(varsayilan kaynak mirror.gcr.io, yedek ghcr.io -- egress alan adlari V3-0 #6).
Telemetri kapali (`--disable-telemetry`).
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from orchestrator.fsperm import make_world_readable
from orchestrator.mirror import MirrorSyncResult

LOG = logging.getLogger(__name__)

SOURCE = "trivy-db"
MIN_DB_BYTES = 50 * 1024 * 1024  # gercek DB ~1.8 GB; bundan kucuk = bozuk/kesik indirme
_VERSION_DIR_RE = re.compile(r"^v-[0-9]{9,12}$")
KEEP_VERSIONS = 2  # aktif + bir onceki (calismakta olan is icin)


@dataclass
class DbInfo:
    version: str  # dizin adi
    updated_at: dt.datetime
    next_update: Optional[dt.datetime]
    downloaded_at: Optional[dt.datetime]


def _parse_ts(value) -> Optional[dt.datetime]:
    if not isinstance(value, str):
        return None
    try:
        # Trivy nanosaniye yazar ("...30.893544587Z"); Python >= 3.11 fromisoformat fazla basamagi keser.
        ts = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return ts if ts.tzinfo else ts.replace(tzinfo=dt.timezone.utc)


def read_metadata(db_dir: Path) -> Optional[dict]:
    try:
        meta = json.loads((db_dir / "db" / "metadata.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return meta if isinstance(meta, dict) else None


def current_db(root: Path) -> Optional[DbInfo]:
    """Aktif DB'yi dogrular (CURRENT -> dizin adi regex, trivy.db var, metadata gecerli)."""
    try:
        name = (root / "CURRENT").read_text(encoding="utf-8").strip()
    except OSError:
        return None
    if not _VERSION_DIR_RE.match(name):
        return None
    d = root / name
    meta = read_metadata(d)
    if meta is None or not (d / "db" / "trivy.db").is_file():
        return None
    updated = _parse_ts(meta.get("UpdatedAt"))
    if updated is None:
        return None
    return DbInfo(name, updated, _parse_ts(meta.get("NextUpdate")), _parse_ts(meta.get("DownloadedAt")))


def db_is_fresh(info: Optional[DbInfo], max_age_seconds: int, now: Optional[dt.datetime] = None) -> bool:
    if info is None:
        return False
    now = now or dt.datetime.now(dt.timezone.utc)
    return (now - info.updated_at).total_seconds() <= max_age_seconds


def _prune(root: Path, keep: int = KEEP_VERSIONS) -> None:
    versions = sorted((p for p in root.iterdir() if p.is_dir() and _VERSION_DIR_RE.match(p.name)), key=lambda p: p.name, reverse=True)
    for old in versions[keep:]:
        shutil.rmtree(old, ignore_errors=True)
    for tmp in root.glob(".dl-*"):
        if tmp.is_dir() and time.time() - tmp.stat().st_mtime > 6 * 3600:
            shutil.rmtree(tmp, ignore_errors=True)


def sync_trivy_db(
    trivy_binary: str, root: Path, db_repository: str = "", min_free_bytes: int = 5 * 1024**3, timeout: int = 1800,
    force: bool = False,
) -> MirrorSyncResult:
    """Yeni DB'yi indir/dogrula/yayinla. Basarisiz indirme AKTIF DB'ye dokunmaz.
    Aktif DB'nin NextUpdate'i gelmediyse indirme ATLANIR (basarili sayilir, 'skipped')."""
    root.mkdir(parents=True, exist_ok=True)
    info = current_db(root)
    now = dt.datetime.now(dt.timezone.utc)
    if not force and info is not None and info.next_update is not None and info.next_update > now:
        return MirrorSyncResult(SOURCE, True, item_count=0, checksum="skipped_up_to_date")
    free = shutil.disk_usage(root).free
    if free < min_free_bytes:
        return MirrorSyncResult(SOURCE, False, error=f"insufficient_disk: free={free}")
    tmp = root / f".dl-{int(time.time())}"
    try:
        tmp.mkdir()
        cmd = [trivy_binary, "image", "--download-db-only", "--cache-dir", str(tmp), "--no-progress", "--disable-telemetry",
               "--skip-version-check", "--quiet"]
        if db_repository:
            cmd += ["--db-repository", db_repository]
        proc = subprocess.run(cmd, capture_output=True, timeout=timeout, env={**{k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "TMPDIR", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "SSL_CERT_FILE")}})
        if proc.returncode != 0:
            return MirrorSyncResult(SOURCE, False, error=f"trivy_exit_{proc.returncode}: {proc.stderr.decode('utf-8', 'replace')[-200:]}")
        db_file = tmp / "db" / "trivy.db"
        meta = read_metadata(tmp)
        if not db_file.is_file() or db_file.stat().st_size < MIN_DB_BYTES:
            return MirrorSyncResult(SOURCE, False, error="db_missing_or_truncated")
        if meta is None or meta.get("Version") != 2 or _parse_ts(meta.get("UpdatedAt")) is None:
            return MirrorSyncResult(SOURCE, False, error="metadata_invalid")
        version = f"v-{int(_parse_ts(meta['UpdatedAt']).timestamp())}"
        target = root / version
        if target.exists():
            shutil.rmtree(target, ignore_errors=True)
        make_world_readable(tmp)  # worker (UID 10001) salt-okunur mount'tan okuyacak
        os.rename(tmp, target)
        pointer_tmp = root / "CURRENT.tmp"
        pointer_tmp.write_text(version, encoding="utf-8")
        os.replace(pointer_tmp, root / "CURRENT")  # atomik yayin
        _prune(root)
        checksum = hashlib.sha256((target / "db" / "metadata.json").read_bytes()).hexdigest()
        return MirrorSyncResult(SOURCE, True, item_count=(target / "db" / "trivy.db").stat().st_size, checksum=checksum)
    except subprocess.TimeoutExpired:
        return MirrorSyncResult(SOURCE, False, error="download_timeout")
    except OSError as exc:
        return MirrorSyncResult(SOURCE, False, error=f"os_error: {exc}"[:300])
    finally:
        if tmp.exists():
            shutil.rmtree(tmp, ignore_errors=True)
