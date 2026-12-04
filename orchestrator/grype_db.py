"""K4: Grype zafiyet DB'sinin mirror'i. SADECE orchestrator (internet var); worker salt-okunur kullanir.

Surumlu dizin + atomik yayin (orchestrator/trivy_db.py ile ayni desen): `<root>/v-<built epoch>/6/
vulnerability.db`, `<root>/CURRENT`. Indirme `grype db update` (butunluk kontrolu grype'a ait); tek dis alan
adi grype.anchore.io (docs/EGRESS_REPORT.md A3). Uygulama guncelleme kontrolu kapali."""

from __future__ import annotations

import datetime as dt
import json
import logging
import os
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Dict, Optional

from orchestrator.fsperm import make_world_readable
from orchestrator.mirror import MirrorSyncResult
from orchestrator.trivy_db import DbInfo, _parse_ts, _prune

LOG = logging.getLogger(__name__)

SOURCE = "grype-db"
SCHEMA_DIR = "6"
MIN_DB_BYTES = 500 * 1024 * 1024  # gercek DB ~3.5 GB
STATUS_FILE = "status.json"
_VERSION_DIR_RE = re.compile(r"^v-[0-9]{9,12}$")
_PASSTHROUGH = ("PATH", "TMPDIR", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "SSL_CERT_FILE")


def _env(cache_dir: Path, update_url: str) -> Dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k in _PASSTHROUGH}
    env.update(HOME=str(cache_dir), GRYPE_DB_CACHE_DIR=str(cache_dir), GRYPE_CHECK_FOR_APP_UPDATE="false",
               GRYPE_DB_AUTO_UPDATE="false", GRYPE_DB_VALIDATE_AGE="false")
    if update_url:
        env["GRYPE_DB_UPDATE_URL"] = update_url
    return env


def current_grype_db(root: Path) -> Optional[DbInfo]:
    """Aktif DB'yi dogrular; `updated_at` = DB'nin YAYIN (built) zamani."""
    try:
        name = (root / "CURRENT").read_text(encoding="utf-8").strip()
    except OSError:
        return None
    if not _VERSION_DIR_RE.match(name):
        return None
    directory = root / name
    try:
        status = json.loads((directory / STATUS_FILE).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(status, dict) or not (directory / SCHEMA_DIR / "vulnerability.db").is_file():
        return None
    built = _parse_ts(status.get("built"))
    if built is None:
        return None
    return DbInfo(name, built, None, _parse_ts(status.get("downloaded_at")))


def sync_grype_db(
    grype_binary: str, root: Path, update_url: str = "", min_free_bytes: int = 9 * 1024**3, timeout: int = 1800,
    min_age_hours: float = 20, force: bool = False,
) -> MirrorSyncResult:
    """Yeni DB'yi indir/dogrula/yayinla. Basarisiz indirme AKTIF DB'ye dokunmaz. Aktif DB `min_age_hours`'tan
    gencse indirme atlanir (DB gunde bir yayinlanir)."""
    root.mkdir(parents=True, exist_ok=True)
    now = dt.datetime.now(dt.timezone.utc)
    info = current_grype_db(root)
    if not force and info is not None and (now - info.updated_at) < dt.timedelta(hours=min_age_hours):
        return MirrorSyncResult(SOURCE, True, item_count=0, checksum="skipped_up_to_date")
    free = shutil.disk_usage(root).free
    if free < min_free_bytes:
        return MirrorSyncResult(SOURCE, False, error=f"insufficient_disk: free={free}")
    tmp = root / f".dl-{int(time.time())}"
    try:
        tmp.mkdir()
        env = _env(tmp, update_url)
        proc = subprocess.run([grype_binary, "db", "update", "-q"], capture_output=True, timeout=timeout, env=env)
        if proc.returncode != 0:
            return MirrorSyncResult(SOURCE, False, error=f"grype_exit_{proc.returncode}: {proc.stderr.decode('utf-8', 'replace')[-200:]}")
        probe = subprocess.run([grype_binary, "db", "status", "-o", "json"], capture_output=True, timeout=300, env=env)
        try:
            status = json.loads(probe.stdout.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return MirrorSyncResult(SOURCE, False, error="status_unparseable")
        built = _parse_ts(status.get("built")) if isinstance(status, dict) else None
        if probe.returncode != 0 or built is None or status.get("valid") is not True:
            return MirrorSyncResult(SOURCE, False, error="status_invalid")
        db_file = tmp / SCHEMA_DIR / "vulnerability.db"
        if not db_file.is_file() or db_file.stat().st_size < MIN_DB_BYTES:
            return MirrorSyncResult(SOURCE, False, error="db_missing_or_truncated")
        (tmp / STATUS_FILE).write_text(json.dumps({
            "built": status.get("built"), "schema": str(status.get("schemaVersion", ""))[:20],
            "downloaded_at": now.isoformat(),
        }), encoding="utf-8")
        version = f"v-{int(built.timestamp())}"
        target = root / version
        if target.exists():
            shutil.rmtree(target, ignore_errors=True)
        make_world_readable(tmp)  # worker (UID 10001) salt-okunur mount'tan okuyacak
        os.rename(tmp, target)
        pointer_tmp = root / "CURRENT.tmp"
        pointer_tmp.write_text(version, encoding="utf-8")
        os.replace(pointer_tmp, root / "CURRENT")  # atomik yayin
        _prune(root)
        return MirrorSyncResult(SOURCE, True, item_count=(target / SCHEMA_DIR / "vulnerability.db").stat().st_size,
                                checksum=str(status.get("from", ""))[-64:] or version)
    except subprocess.TimeoutExpired:
        return MirrorSyncResult(SOURCE, False, error="download_timeout")
    except OSError as exc:
        return MirrorSyncResult(SOURCE, False, error=f"os_error: {exc}"[:300])
    finally:
        if tmp.exists():
            shutil.rmtree(tmp, ignore_errors=True)
