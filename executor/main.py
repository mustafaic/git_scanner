"""Executor (V3-3 S2/S7): SSH anahtarlarinin yasadigi TEK servis. Worker'a is BIRAKMAZ ve ciktiyi
YORUMLAMAZ: hedefin ham toplayici ciktisini (sinirli, GUVENILMEYEN) `host_scans.raw_output`a yazar;
ayristirma/eslestirme orchestrator'dadir (anahtar tutan surecte guvenilmeyen girdi ayristirilmaz).

Guvenlik: kill-switch her dongude VE her baglantidan hemen once kontrol edilir; ayni anda en fazla
`executor_max_concurrency` oturum; her SSH eylemi (baslangic + sonuc) audit_log'a yazilir; kalici hatada
(host anahtari uyusmazligi, yetki reddi) otomatik yeniden deneme 24 saatte bir (kilitlenme/SOC alarmi
yaratmamak icin); gecici hatada 1 saatte bir.
"""

from __future__ import annotations

import datetime as dt
import logging
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, List, Optional

from sqlalchemy import or_, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert

from core.config import Settings, load_settings
from core.db import init_engine, session_scope
from core.logging_setup import configure_logging
from core.models import AuditLog, Host, HostScan, SystemHeartbeat
from core.settings_store import HOST_KILL_SWITCH_KEY, get_setting
from executor.ssh import PERMANENT_ERRORS, CollectResult, SshTarget, collect

LOG = logging.getLogger(__name__)

TRANSIENT_RETRY_MINUTES = 60
PERMANENT_RETRY_HOURS = 24
MAX_RAW_BYTES = 9 * 1024 * 1024


def kill_switch_on(session: Any) -> bool:
    value = get_setting(session, HOST_KILL_SWITCH_KEY, default={}) or {}
    return bool(value.get("stopped"))


def _audit(session: Any, action: str, host: Host, detail: dict) -> None:
    session.add(AuditLog(actor_user_id=None, actor_username="executor", action=action, target_type="host",
                         target_id=str(host.id), detail={"hostname": host.hostname, "ip": host.ip, **detail}))


def due_host_ids(session: Any, limit: int, now: Optional[dt.datetime] = None) -> List[int]:
    now = now or dt.datetime.now(dt.timezone.utc)
    hosts = session.execute(select(Host).where(Host.enabled.is_(True)).order_by(Host.last_collect_at.asc().nullsfirst())).scalars().all()
    due: List[int] = []
    for h in hosts:
        if h.last_collect_at is None:
            due.append(h.id)
        else:
            age = now - h.last_collect_at
            if h.last_collect_status == "ok":
                wait = dt.timedelta(hours=h.scan_frequency_hours)
            elif h.last_collect_error in PERMANENT_ERRORS:
                wait = dt.timedelta(hours=PERMANENT_RETRY_HOURS)
            else:
                wait = dt.timedelta(minutes=min(TRANSIENT_RETRY_MINUTES, h.scan_frequency_hours * 60))
            if age >= wait:
                due.append(h.id)
        if len(due) >= limit:
            break
    return due


def collect_one(host_id: int, cfg: Settings, collect_fn: Callable[..., CollectResult] = collect, sleeper: Callable[[float], None] = time.sleep) -> str:
    """Donen: 'ok' | hata kodu | 'skipped'."""
    with session_scope() as session:
        host = session.get(Host, host_id)
        if host is None or not host.enabled or kill_switch_on(session):
            return "skipped"  # baglantidan hemen once son kontrol
        target = SshTarget(host.id, host.ip, host.ssh_port, host.ssh_user, host.credential_ref, host.host_key, host.environment)
        _audit(session, "host_ssh_collect_start", host, {"port": host.ssh_port, "user": host.ssh_user, "credential_ref": host.credential_ref})

    started = time.monotonic()
    result = collect_fn(target, cfg.executor_key_dir, cfg.executor_ssh_timeout_seconds)
    if not result.ok and result.error not in PERMANENT_ERRORS:
        sleeper(cfg.executor_retry_delay_seconds)
        with session_scope() as session:
            if kill_switch_on(session):
                return "skipped"
        result = collect_fn(target, cfg.executor_key_dir, cfg.executor_ssh_timeout_seconds)  # tek yeniden deneme

    duration_ms = int((time.monotonic() - started) * 1000)
    now = dt.datetime.now(dt.timezone.utc)
    with session_scope() as session:
        host = session.get(Host, host_id)
        if host is None:
            return "skipped"
        host.last_collect_at = now
        if result.ok:
            host.last_collect_status, host.last_collect_error = "ok", None
            session.add(HostScan(host_id=host_id, status="collected", raw_output=result.stdout.decode("utf-8", errors="replace"),
                                 raw_bytes=len(result.stdout), started_at=now))
            outcome = "ok"
        else:
            host.last_collect_status, host.last_collect_error = "failed", (result.error or "unknown")[:300]
            session.add(HostScan(host_id=host_id, status="collect_failed", error=(result.error or "unknown")[:300],
                                 details={"detail": result.detail[:200]}, started_at=now, finished_at=now))
            outcome = result.error or "unknown"
            if result.error == "host_key_mismatch":
                LOG.error("HOST ANAHTARI UYUSMUYOR (olasi MITM veya yeniden kurulum): host_id=%s", host_id)
        _audit(session, "host_ssh_collect_result", host, {"result": outcome, "duration_ms": duration_ms,
                                                           "bytes": len(result.stdout) if result.ok else 0})
    return outcome


def run_cycle(cfg: Settings, collect_fn: Callable[..., CollectResult] = collect, sleeper: Callable[[float], None] = time.sleep) -> dict:
    with session_scope() as session:
        if not cfg.host_scan_enabled or kill_switch_on(session):
            return {"stopped": True}
        ids = due_host_ids(session, limit=max(1, cfg.executor_max_concurrency * 4))
    results = {}
    if ids:
        with ThreadPoolExecutor(max_workers=max(1, cfg.executor_max_concurrency)) as pool:
            for hid, outcome in zip(ids, pool.map(lambda i: collect_one(i, cfg, collect_fn, sleeper), ids)):
                results[hid] = outcome
    with session_scope() as session:
        session.execute(
            pg_insert(SystemHeartbeat).values(component="executor", last_success_at=dt.datetime.now(dt.timezone.utc), detail={"hosts": len(ids)})
            .on_conflict_do_update(index_elements=[SystemHeartbeat.component],
                                   set_={"last_success_at": dt.datetime.now(dt.timezone.utc), "detail": {"hosts": len(ids)}})
        )
    return {"collected": results}


def main() -> None:
    cfg = load_settings()
    configure_logging("executor", cfg.log_level)
    init_engine(cfg.database_url)
    LOG.info("Executor basladi (enabled=%s, concurrency=%s)", cfg.host_scan_enabled, cfg.executor_max_concurrency)
    while True:
        try:
            run_cycle(cfg)
        except Exception:  # noqa: BLE001
            LOG.exception("Executor dongusunde beklenmeyen hata")
        time.sleep(cfg.executor_poll_seconds)


if __name__ == "__main__":
    main()
