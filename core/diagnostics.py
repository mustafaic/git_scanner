"""Bounded local incident history. Never persist formatted logs, arguments or exception text."""
from __future__ import annotations

import json
import logging
import os
import re
import sqlite3
import threading
import time
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path

RETENTION = (1, 7, 14, 30, 60, 90)
LIMIT = 25000
SERVICES = ("app", "orchestrator", "watchdog")
UNAVAILABLE = (sqlite3.Error, OSError)
_ROOT = Path(__file__).resolve().parents[1]


def enabled():
    return bool(os.getenv("DIAGNOSTICS_DIR"))


def stamp(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat(timespec="seconds")


@contextmanager
def _db(*, write=False):
    if not enabled():
        raise OSError("Diagnostics not configured")
    path = Path(os.environ["DIAGNOSTICS_DIR"]) / "events.sqlite3"
    with closing(sqlite3.connect(path, timeout=0.25)) as db, db:
        db.row_factory = sqlite3.Row
        if not db.execute("PRAGMA user_version").fetchone()[0]:
            db.executescript("""
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY, at INTEGER, service TEXT, level TEXT,
                    event TEXT, location TEXT, exception TEXT, trace TEXT
                );
                CREATE INDEX IF NOT EXISTS events_time ON events(at);
                CREATE TABLE IF NOT EXISTS services (service TEXT PRIMARY KEY, seen INTEGER, active INTEGER);
                CREATE TABLE IF NOT EXISTS config (id INTEGER PRIMARY KEY, days INTEGER);
                INSERT OR IGNORE INTO config VALUES(1,14);
                PRAGMA user_version=1;
            """)
        if write:
            db.execute("BEGIN IMMEDIATE")
        yield db


def _days(db):
    return db.execute("SELECT days FROM config WHERE id=1").fetchone()[0]


def _prune(db, now):
    cutoff = now - _days(db) * 86400
    db.execute("DELETE FROM events WHERE at < ?", (cutoff,))
    db.execute("DELETE FROM services WHERE seen < ?", (cutoff,))


def retain(days):
    if days not in RETENTION:
        raise ValueError("Unsupported retention")
    with _db(write=True) as db:
        db.execute("UPDATE config SET days=? WHERE id=1", (days,))
        _prune(db, int(time.time()))


def _insert(db, now, service, level, event, location="", exception="", trace=""):
    row = db.execute("INSERT INTO events(at, service, level, event, location, exception, trace) "
                     "VALUES(?,?,?,?,?,?,?)", (now, service, level, event, location, exception, trace))
    db.execute("DELETE FROM events WHERE id<=?", (row.lastrowid - LIMIT,))


def _location(filename, func, line):
    # Use code names only. No absolute paths, source lines, arguments or locals.
    file = Path(filename)
    if not file.is_relative_to(_ROOT):
        return ""
    relative = file.relative_to(_ROOT).as_posix()
    if not re.fullmatch(r"(app|orchestrator|core|watchdog|adapters)/[\w/]+\.py", relative):
        return ""
    return f"{relative}:{int(line)}:{func if func.isidentifier() else 'module'}"[:150]


def record(service, level, event, location="", exc_info=None):
    kind, frames = "", []
    if exc_info and exc_info[0]:
        kind = exc_info[0].__name__[:80]
        tb = exc_info[2]
        while tb:
            code = tb.tb_frame.f_code
            point = _location(code.co_filename, code.co_name, tb.tb_lineno)
            if point:
                frames.append(point)
            tb = tb.tb_next
    try:
        with _db(write=True) as db:
            _insert(db, int(time.time()), service, level, event, location, kind, " > ".join(frames[-8:]))
    except UNAVAILABLE:
        # Diagnostics must not turn a disk error into an application outage.
        return


class IncidentHandler(logging.Handler):
    def __init__(self, service):
        super().__init__(logging.WARNING)
        self.service = service

    def emit(self, entry):
        place = _location(entry.pathname, entry.funcName or "", entry.lineno)
        if not place:
            return
        event = "application_log"
        # The message only selects a fixed category. Even interpolated log strings stay private.
        template = entry.msg.casefold() if isinstance(entry.msg, str) else ""
        for key, label in (("heartbeat bayat", "heartbeat_stale"), ("heartbeat ping", "heartbeat_failed"),
                           ("github app", "github_configuration"), ("senkron", "sync_failed"),
                           ("bildirim", "notification_failure"), ("tarama", "scan_warning"),
                           ("token", "credential_configuration"), ("poll", "poll_failure")):
            if key in template:
                event = label
                break
        level = "CRITICAL" if entry.levelno >= logging.CRITICAL else "ERROR" if entry.levelno >= logging.ERROR else "WARNING"
        record(self.service, level, event, place, entry.exc_info)


def _pulse(service, action):
    now = int(time.time())
    try:
        with _db(write=True) as db:
            _prune(db, now)
            last = db.execute("SELECT * FROM services WHERE service=?", (service,)).fetchone()
            if action == "start" and last and last["active"]:
                _insert(db, now, service, "WARNING", "previous_stop_unconfirmed", stamp(last["seen"]))
            elif action == "tick" and last and now - last["seen"] > 180:
                _insert(db, now, service, "WARNING", "heartbeat_gap", stamp(last["seen"]))
            if action != "tick":
                _insert(db, now, service, "INFO", "service_" + action)
            db.execute("INSERT OR REPLACE INTO services VALUES(?,?,?)", (service, now, action != "stop"))
    except UNAVAILABLE:
        return


@contextmanager
def monitor(service):
    if not enabled():
        yield
        return
    done = threading.Event()

    def run():
        while not done.wait(60):
            _pulse(service, "tick")

    _pulse(service, "start")
    thread = threading.Thread(target=run, name="diagnostics", daemon=True)
    thread.start()
    try:
        yield
    finally:
        done.set()
        thread.join(timeout=1)
        _pulse(service, "stop")


class IncidentMiddleware:
    def __init__(self, app, service):
        self.app, self.service = app, service

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            with monitor(self.service):
                return await self.app(scope, receive, send)
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        async def observe(message):
            if message["type"] == "http.response.start" and message["status"] >= 500:
                route = getattr(scope.get("route"), "path", "")
                record(self.service, "ERROR", f"http_{message['status']}", route)
            await send(message)

        try:
            await self.app(scope, receive, observe)
        except Exception as exc:
            route = getattr(scope.get("route"), "path", "")
            record(self.service, "ERROR", "request_exception", route, (type(exc), exc, exc.__traceback__))
            raise


def snapshot(hours=0, *, summary=False):
    now = int(time.time())
    with _db() as db:
        db.execute("BEGIN")
        days = _days(db)
        cutoff = now - min(hours or days * 24, days * 24) * 3600
        rows = db.execute("SELECT service,seen,active FROM services WHERE seen>=? ORDER BY service",
                          (now - days * 86400,)).fetchall()
        services = {r["service"]: {"last_seen": stamp(r["seen"]), "state": (
            "stopped" if not r["active"] else "stale" if now - r["seen"] > 180 else "running")} for r in rows}
        stats = db.execute("SELECT count(*) total, count(*) FILTER (WHERE level IN ('ERROR','CRITICAL')) errors, "
                           "count(*) FILTER (WHERE level='WARNING') warnings FROM events WHERE at>=?", (cutoff,))
        result = dict(stats.fetchone(), retention_days=days, generated_at=stamp(now), since=stamp(cutoff),
                      services=services, capacity=LIMIT)
        if not summary:
            result["events"] = [
                {**dict(row), "at": stamp(row["at"])} for row in db.execute(
                    "SELECT at,service,level,event,location,exception,trace FROM events WHERE at>=? ORDER BY id",
                    (cutoff,))
            ]
        return result


if __name__ == "__main__":
    print(json.dumps(snapshot(), indent=2))
