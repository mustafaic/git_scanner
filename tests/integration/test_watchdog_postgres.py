from __future__ import annotations

import datetime as dt
import os
import sys
from pathlib import Path

import httpx
import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core import db as core_db  # noqa: E402
from core.config import Settings  # noqa: E402
from watchdog.main import check_and_ping  # noqa: E402

DATABASE_URL = os.environ.get("DATABASE_URL")

pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="DATABASE_URL ayarli degil (gercek Postgres gerekir)")


@pytest.fixture(autouse=True)
def _init_core_db_and_clean():
    engine = create_engine(DATABASE_URL, future=True)
    core_db.init_engine(DATABASE_URL)
    with engine.begin() as conn:
        conn.execute(text("DELETE FROM system_heartbeats"))
    yield
    engine.dispose()


def _insert_heartbeat(age_seconds: float) -> None:
    engine = create_engine(DATABASE_URL, future=True)
    last_success_at = dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=age_seconds)
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO system_heartbeats (component, last_success_at, detail) "
                "VALUES ('orchestrator', :ts, '{}'::jsonb)"
            ),
            {"ts": last_success_at},
        )
    engine.dispose()


def _settings(heartbeat_url=None) -> Settings:
    return Settings(database_url=DATABASE_URL, heartbeat_stale_threshold_seconds=60, heartbeat_url=heartbeat_url)


def test_no_heartbeat_row_is_unhealthy():
    healthy = check_and_ping(_settings())
    assert healthy is False


def test_fresh_heartbeat_is_healthy():
    _insert_heartbeat(age_seconds=5)
    healthy = check_and_ping(_settings())
    assert healthy is True


def test_stale_heartbeat_is_unhealthy():
    _insert_heartbeat(age_seconds=600)
    healthy = check_and_ping(_settings())
    assert healthy is False


def test_healthy_with_heartbeat_url_pings_it():
    _insert_heartbeat(age_seconds=5)
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(200)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    healthy = check_and_ping(_settings(heartbeat_url="http://heartbeat.internal/ping"), http_client=client)
    assert healthy is True
    assert calls == ["http://heartbeat.internal/ping"]


# --- V3: dongu heartbeat'leri (mirror/Hat B/canary/imaj) ------------------------------

def _hb(component: str, age_hours: float) -> None:
    engine = create_engine(DATABASE_URL, future=True)
    ts = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=age_hours)
    with engine.begin() as conn:
        conn.execute(
            text("INSERT INTO system_heartbeats (component, last_success_at, detail) VALUES (:c, :ts, '{}'::jsonb)"),
            {"c": component, "ts": ts},
        )
    engine.dispose()


def _stale(settings=None):
    from watchdog.main import stale_loop_components

    with core_db.session_scope() as session:
        return stale_loop_components(session, settings or _settings())


def test_no_loop_heartbeats_means_no_alarm_fresh_install_or_feature_off():
    assert _stale() == []


def test_loop_alarm_threshold_is_two_intervals_plus_one_hour():
    s = _settings()
    # varsayilanlar: mirror 24s, hat_b 6s, canary 24s, trivy-db 12s, image 6s
    for component, interval in (("mirror_sync", 24), ("hat_b", 6), ("canary", 24), ("mirror_trivy", 12), ("image_scan", 6)):
        threshold = 2 * interval + 1
        _hb(component, threshold - 0.5)
    assert _stale(s) == []
    engine = create_engine(DATABASE_URL, future=True)
    with engine.begin() as conn:
        conn.execute(text("UPDATE system_heartbeats SET last_success_at = now() - interval '14 hours' WHERE component = 'image_scan'"))
        conn.execute(text("UPDATE system_heartbeats SET last_success_at = now() - interval '26 hours' WHERE component = 'mirror_trivy'"))
    engine.dispose()
    assert sorted(_stale(s)) == ["image_scan", "mirror_trivy"]


def test_canary_failed_record_alarms_immediately():
    _hb("canary_failed", 0)
    assert _stale() == ["canary_failed"]

