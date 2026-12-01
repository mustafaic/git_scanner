"""A2 (D3), ISTEGE BAGLI ve VARSAYILAN KAPALI: yerel build imajin `docker save` arsivini hosttan alir.

YALNIZ elle calistirilir (zamanlayici bunu HIC cagirmaz):

  python -m executor.image_save --ip 10.0.0.5 --port 22 --user secscanner --environment prod \\
      --credential-ref prod-imagesave --host-key "ssh-ed25519 AAAA..." --image-id sha256:<64 hex>

Kosullar: `HOST_IMAGE_SAVE_ENABLED=true` (docker-compose.image-save.yml), hostta `install.sh
--with-image-save` (ayri anahtar -> forced command `secscan-docker-save`), kill-switch kapali. Uzak komut
argumani YOKTUR; imaj ID'si standart girdiden gider ve hostta tekrar dogrulanir. Cikti bellege degil
dosyaya akitilir ve boyut siniri asilinca oturum kesilir. Baslangic ve sonuc audit_log'a yazilir."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import re
import shutil
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from sqlalchemy import text

from core.config import Settings, load_settings
from core.db import init_engine, session_scope
from core.logging_setup import configure_logging
from executor.main import database_url, kill_switch_on
from executor.ssh import CollectResult, SshTarget, collect

LOG = logging.getLogger(__name__)

IMAGE_ID_RE = re.compile(r"^sha256:[a-f0-9]{64}$")
KILL_POLL_SECONDS = 2.0


def audit(ip: str, action: str, detail: Dict[str, Any]) -> None:
    with session_scope() as session:
        session.execute(
            text("SELECT executor_save_audit(:a, :ip, CAST(:d AS jsonb))"), {"a": action, "ip": ip, "d": json.dumps(detail)}
        )


def _looks_like_tar(path: Path) -> bool:
    """Yalniz bicim imzasi (ustar); icerik dogrulamasi orchestrator/image_import.py'dedir."""
    with path.open("rb") as handle:
        handle.seek(257)
        return handle.read(5) == b"ustar"


async def fetch_image(
    target: SshTarget, key_dir: str, image_id: str, dest_dir: Path, max_bytes: int, timeout_seconds: float,
    proxy: str = "", ssh_binary: str = "ssh", stop: Optional[asyncio.Event] = None,
) -> CollectResult:
    """Basarida `dest_dir/<hex>.tar` olusur; her hata durumunda yarim dosya silinir."""
    if not IMAGE_ID_RE.match(image_id):
        return CollectResult(False, error="invalid_image_id")
    hex_id = image_id.split(":", 1)[1]
    final, part = dest_dir / f"{hex_id}.tar", dest_dir / f"{hex_id}.tar.part"
    if final.exists():
        return CollectResult(False, error="archive_already_present")
    if shutil.disk_usage(dest_dir).free < max_bytes:
        return CollectResult(False, error="insufficient_disk")
    part.unlink(missing_ok=True)
    done = False
    try:
        fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
        with os.fdopen(fd, "wb") as out:
            result = await collect(
                target, key_dir, timeout_seconds=timeout_seconds, ssh_binary=ssh_binary, max_bytes=max_bytes, proxy=proxy,
                stop=stop, stdin_data=(image_id + "\n").encode("ascii"), sink=out.write,
            )
        if result.ok and not _looks_like_tar(part):
            # Or. toplama anahtari verildi: hostta toplayici calisti, gelen sey arsiv degil.
            return CollectResult(False, error="not_an_archive", executed=True)
        if result.ok:
            os.replace(part, final)
            done = True
        return result
    finally:
        if not done:
            part.unlink(missing_ok=True)


async def _watch(stop: asyncio.Event, kill: Callable[[], bool]) -> None:
    while not stop.is_set():
        await asyncio.sleep(KILL_POLL_SECONDS)
        if await asyncio.to_thread(kill):
            stop.set()


async def run(args: argparse.Namespace, cfg: Settings, kill: Callable[[], bool] = kill_switch_on,
              record: Callable[[str, str, Dict[str, Any]], None] = audit, **fetch_kwargs: Any) -> CollectResult:
    if not cfg.host_image_save_enabled:
        return CollectResult(False, error="image_save_disabled")
    if await asyncio.to_thread(kill):
        return CollectResult(False, error="kill_switch")
    target = SshTarget(0, args.ip, args.port, args.user, args.credential_ref, args.host_key, args.environment)
    detail = {"image_id": args.image_id[:80], "credential_ref": args.credential_ref[:64]}
    await asyncio.to_thread(record, args.ip, "host_image_save_start", detail)
    stop = asyncio.Event()
    watcher = asyncio.ensure_future(_watch(stop, kill))
    result = CollectResult(False, error="executor_error")
    try:
        result = await fetch_image(
            target, cfg.executor_key_dir, args.image_id, Path(cfg.image_import_dir), cfg.image_save_max_bytes,
            cfg.image_save_timeout_seconds, proxy=cfg.executor_ssh_proxy, stop=stop, **fetch_kwargs,
        )
    finally:
        watcher.cancel()
        await asyncio.gather(watcher, return_exceptions=True)
        await asyncio.to_thread(
            record, args.ip, "host_image_save_result",
            {**detail, "ok": result.ok, "error": result.error, "detail": result.detail[:200]})
    return result


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Fetch a docker save archive from one approved host (manual, off by default).")
    parser.add_argument("--ip", required=True)
    parser.add_argument("--port", type=int, default=22)
    parser.add_argument("--user", default="secscanner")
    parser.add_argument("--environment", required=True, choices=["prod", "nonprod"])
    parser.add_argument("--credential-ref", required=True)
    parser.add_argument("--host-key", required=True, help="pinned host public key, single line")
    parser.add_argument("--image-id", required=True)
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    cfg = load_settings()
    configure_logging("executor", cfg.log_level)
    if not cfg.host_image_save_enabled:
        print("image_save_disabled: HOST_IMAGE_SAVE_ENABLED=false", file=sys.stderr)
        return 2
    init_engine(database_url(cfg))
    result = asyncio.run(run(args, cfg))
    if result.ok:
        print(f"ok: {cfg.image_import_dir}/{args.image_id.split(':', 1)[1]}.tar")
        return 0
    print(f"failed: {result.error} {result.detail}".strip(), file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
