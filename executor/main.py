"""Executor (S2/S7, A1): SSH anahtarlarinin yasadigi TEK servis.

Orchestrator ile YALNIZ Postgres uzerinden, kisitli `secscan_executor` roluyle konusur (core/db_roles.py):
kendi job'larini okur, durumunu gunceller, ham sonucu `raw_collections`'a yazar; baska tabloya erisemez.
Ciktiyi YORUMLAMAZ (anahtar tutan surecte guvenilmeyen girdi ayristirilmaz).

Guvenlik: kill-switch her dongude, her baglantidan hemen once VE oturum SURERKEN kontrol edilir; ayni anda
en fazla `executor_max_concurrency` oturum; bakim penceresi baglanmadan once tekrar kontrol edilir; her SSH
eylemi (baslangic + sonuc) audit_log'a yazilir. Zamanlama, gunluk limit ve geri cekilme orchestrator'dadir.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import hashlib
import json
import logging
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, List, Optional, Set

from sqlalchemy import text
from sqlalchemy.engine import make_url

from core.config import Settings, load_settings
from core.db import init_engine, session_scope
from core.host_schedule import PERMANENT_ERRORS, in_window
from core.logging_setup import configure_logging
from executor.ssh import ERR_CONNECT, ERR_KILLED, ERR_TIMEOUT, CollectResult, SshTarget, collect

LOG = logging.getLogger(__name__)

KILL_POLL_SECONDS = 2.0
ERR_EXECUTOR = "executor_error"
DISABLED_SLEEP_SECONDS = 3600
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]+")

CollectFn = Callable[..., Awaitable[CollectResult]]


@dataclass
class Job:
    id: int
    hostname: str
    target: SshTarget


def database_url(cfg: Settings) -> str:
    """Parola URL'de yoksa dosyadan (0400) okunur; ortam degiskenine/loga yazilmaz."""
    url = make_url(cfg.database_url)
    if not url.password:
        password = Path(cfg.executor_db_password_file).read_text(encoding="utf-8").strip()
        url = url.set(password=password)
    return url.render_as_string(hide_password=False)


def _clean(value: str, limit: int = 200) -> str:
    return _CTRL_RE.sub(" ", value or "").strip()[:limit]


# --- DB (yalniz izinli nesneler; ORM yok) -----------------------------------------------------------


def kill_switch_on() -> bool:
    with session_scope() as session:
        return bool(session.execute(text("SELECT executor_kill_switch()")).scalar_one())


def audit(job_id: int, action: str, detail: Dict[str, Any]) -> None:
    with session_scope() as session:
        session.execute(
            text("SELECT executor_audit(:j, :a, CAST(:d AS jsonb))"), {"j": job_id, "a": action, "d": json.dumps(detail)}
        )


def heartbeat(detail: Dict[str, Any]) -> None:
    with session_scope() as session:
        session.execute(text("SELECT executor_heartbeat(CAST(:d AS jsonb))"), {"d": json.dumps(detail)})


def claim_jobs(limit: int, now: Optional[dt.datetime] = None) -> List[Job]:
    now = now or dt.datetime.now(dt.timezone.utc)
    claimed: List[Job] = []
    if limit <= 0:
        return claimed
    with session_scope() as session:
        candidates = session.execute(text(
            "SELECT id, maintenance_window FROM collection_jobs WHERE status = 'pending' AND not_before <= :now "
            "ORDER BY not_before, id LIMIT 500"), {"now": now}).all()
    for job_id, window in candidates:
        if len(claimed) >= limit:
            break
        if not in_window(window, now):
            continue
        with session_scope() as session:
            row = session.execute(text(
                "UPDATE collection_jobs SET status = 'running', claimed_at = now() WHERE id = :id AND status = 'pending' "
                "RETURNING id, host_id, hostname, ip, ssh_port, ssh_user, credential_ref, host_key, environment"),
                {"id": job_id}).first()
        if row is not None:
            claimed.append(Job(row.id, row.hostname, SshTarget(
                row.host_id, row.ip, row.ssh_port, row.ssh_user, row.credential_ref, row.host_key, row.environment)))
    return claimed


def cancel_job(job_id: int, reason: str) -> None:
    with session_scope() as session:
        session.execute(text(
            "UPDATE collection_jobs SET status = 'cancelled', finished_at = now(), error = :e WHERE id = :id"),
            {"id": job_id, "e": reason})


def finish_job(job_id: int, result: CollectResult, duration_ms: int) -> None:
    payload = result.stdout if result.ok else None
    outcome = "ok" if result.ok else (result.error or ERR_EXECUTOR)[:40]
    with session_scope() as session:  # ham sonuc ve job durumu TEK transaction
        session.execute(text(
            "INSERT INTO raw_collections (job_id, outcome, executed, payload, payload_bytes, detail, duration_ms) "
            "VALUES (:j, :o, :x, :p, :n, :d, :ms)"),
            {"j": job_id, "o": outcome, "x": result.executed, "p": payload, "n": len(payload or b""),
             "d": _clean(result.detail) or None, "ms": duration_ms})
        session.execute(text(
            "UPDATE collection_jobs SET status = :s, finished_at = now(), error = :e WHERE id = :id"),
            {"id": job_id, "s": "done" if result.ok else "failed", "e": None if result.ok else outcome})


# --- is yurutme -------------------------------------------------------------------------------------


async def _watch_kill_switch(stop: asyncio.Event, interval: float) -> None:
    while not stop.is_set():
        await asyncio.sleep(interval)
        try:
            if await asyncio.to_thread(kill_switch_on):
                stop.set()
        except Exception:  # noqa: BLE001 -- DB okunamiyorsa guvenli taraf: oturumu kes
            LOG.exception("Kill-switch okunamadi; oturum durduruluyor")
            stop.set()


async def run_job(
    job: Job, cfg: Settings, collect_fn: CollectFn = collect,
    sleeper: Callable[[float], Awaitable[None]] = asyncio.sleep, kill_poll: float = KILL_POLL_SECONDS,
) -> str:
    """Donen: 'ok' | hata kodu | 'cancelled'."""
    try:
        if await asyncio.to_thread(kill_switch_on):  # baglantidan hemen once
            await asyncio.to_thread(cancel_job, job.id, "kill_switch")
            return "cancelled"
        await asyncio.to_thread(audit, job.id, "host_ssh_collect_start", {
            "port": job.target.port, "user": job.target.user, "credential_ref": job.target.credential_ref})
        started = time.monotonic()
        stop = asyncio.Event()
        watcher = asyncio.ensure_future(_watch_kill_switch(stop, kill_poll))

        async def attempt() -> CollectResult:
            return await collect_fn(
                job.target, cfg.executor_key_dir, cfg.executor_ssh_timeout_seconds,
                max_bytes=cfg.executor_max_output_bytes, proxy=cfg.executor_ssh_proxy, stop=stop)

        try:
            result = await attempt()
            # Tek yeniden deneme YALNIZ toplayici calismadiysa (hedefe ikinci kez yuk bindirme).
            if not result.ok and not result.executed and result.error in (ERR_CONNECT, ERR_TIMEOUT):
                await sleeper(cfg.executor_retry_delay_seconds)
                if stop.is_set() or await asyncio.to_thread(kill_switch_on):
                    result = CollectResult(False, error=ERR_KILLED)
                else:
                    result = await attempt()
        finally:
            watcher.cancel()
            await asyncio.gather(watcher, return_exceptions=True)

        duration_ms = int((time.monotonic() - started) * 1000)
        await asyncio.to_thread(finish_job, job.id, result, duration_ms)
        outcome = "ok" if result.ok else (result.error or ERR_EXECUTOR)
        detail: Dict[str, Any] = {"result": outcome, "duration_ms": duration_ms, "bytes": len(result.stdout) if result.ok else 0}
        if result.ok:
            detail["sha256"] = hashlib.sha256(result.stdout).hexdigest()
        await asyncio.to_thread(audit, job.id, "host_ssh_collect_result", detail)
        if outcome == "host_key_mismatch":
            LOG.error("HOST ANAHTARI UYUSMUYOR (olasi MITM veya yeniden kurulum): host_id=%s", job.target.host_id)
        elif not result.ok:
            level = logging.ERROR if outcome in PERMANENT_ERRORS else logging.WARNING
            LOG.log(level, "Toplama basarisiz: host_id=%s sonuc=%s", job.target.host_id, outcome)
        return outcome
    except Exception:  # noqa: BLE001 -- tek host hatasi digerlerini ve donguyu etkilemez
        LOG.exception("Job islenirken beklenmeyen hata: job_id=%s", job.id)
        try:
            # toplayici calismis olabilir: gunluk limit icin guvenli taraf executed=True
            await asyncio.to_thread(finish_job, job.id, CollectResult(False, error=ERR_EXECUTOR, executed=True), 0)
        except Exception:  # noqa: BLE001
            LOG.exception("Job sonucu yazilamadi (orchestrator bayat job'u kapatacak): job_id=%s", job.id)
        return ERR_EXECUTOR


class Runner:
    """Sinirli eszamanlilik: bos yuva kadar job alir; tur uzun suren oturumlari beklemez."""

    def __init__(self, cfg: Settings, collect_fn: CollectFn = collect, **job_kwargs: Any) -> None:
        self.cfg = cfg
        self.collect_fn = collect_fn
        self.job_kwargs = job_kwargs
        self.active: Set[asyncio.Task] = set()

    async def tick(self) -> int:
        """Donen: bu turda baslatilan job sayisi."""
        self.active = {t for t in self.active if not t.done()}
        stopped = await asyncio.to_thread(kill_switch_on)
        await asyncio.to_thread(heartbeat, {"active": len(self.active), "stopped": stopped})
        if stopped:
            return 0
        jobs = await asyncio.to_thread(claim_jobs, max(1, self.cfg.executor_max_concurrency) - len(self.active))
        for job in jobs:
            self.active.add(asyncio.ensure_future(run_job(job, self.cfg, self.collect_fn, **self.job_kwargs)))
        return len(jobs)

    async def drain(self) -> None:
        if self.active:
            await asyncio.gather(*self.active, return_exceptions=True)
        self.active = set()


async def serve(cfg: Settings) -> None:
    runner = Runner(cfg)
    while True:
        try:
            await runner.tick()
        except Exception:  # noqa: BLE001
            LOG.exception("Executor dongusunde beklenmeyen hata")
        if runner.active:  # bir yuva bosalinca hemen yeni job al
            await asyncio.wait(runner.active, timeout=cfg.executor_poll_seconds, return_when=asyncio.FIRST_COMPLETED)
        else:
            await asyncio.sleep(cfg.executor_poll_seconds)


def main() -> None:
    cfg = load_settings()
    configure_logging("executor", cfg.log_level)
    if not cfg.host_scan_enabled:
        LOG.info("Sunucu taramasi kapali (HOST_SCAN_ENABLED=false): executor bosta, DB/SSH baglantisi yok")
        while True:
            time.sleep(DISABLED_SLEEP_SECONDS)
    init_engine(database_url(cfg))
    LOG.info("Executor basladi (concurrency=%s, proxy=%s)", cfg.executor_max_concurrency, cfg.executor_ssh_proxy or "-")
    asyncio.run(serve(cfg))


if __name__ == "__main__":
    main()
