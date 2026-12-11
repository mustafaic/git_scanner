import json
import logging
import sys

import pytest
from starlette.testclient import TestClient
from fastapi import FastAPI, HTTPException

from core import diagnostics as d


@pytest.fixture(autouse=True)
def log_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("DIAGNOSTICS_DIR", str(tmp_path))


def test_retention_and_cap(monkeypatch):
    now = 1800000000
    monkeypatch.setattr(d.time, "time", lambda: now)
    monkeypatch.setattr(d, "LIMIT", 3)
    for i in range(5):
        d.record("app", "ERROR", f"event_{i}")
    assert [r["event"] for r in d.snapshot()["events"]] == ["event_2", "event_3", "event_4"]
    now += 86401
    assert d.snapshot(24)["total"] == 0 and d.snapshot()["errors"] == 3
    d.retain(1)
    d.retain(30)
    assert not d.snapshot()["events"]
    with pytest.raises(ValueError):
        d.retain(-1)
    d.record("app", "WARNING", "expired")
    now += 31 * 86400
    d._pulse("app", "tick")
    d.retain(90)
    assert d.snapshot()["total"] == 0


def test_incident_history_without_sensitive_data():
    handler = d.IncidentHandler("orchestrator")
    try:
        raise ValueError("sensitive exception")
    except ValueError:
        handler.emit(logging.LogRecord("private", logging.ERROR, str(d._ROOT / "orchestrator" / "main.py"),
                                      71, "sensitive message %s", ("sensitive arg",), sys.exc_info(), "sync"))
    report = d.snapshot()
    assert "sensitive" not in json.dumps(report)
    assert report["events"][0]["location"] == "orchestrator/main.py:71:sync"
    assert report["events"][0]["exception"] == "ValueError"


def test_restart_and_gaps(monkeypatch):
    now = 1800000000
    monkeypatch.setattr(d.time, "time", lambda: now)
    d._pulse("app", "start")
    now += 181
    assert d.snapshot()["services"]["app"]["state"] == "stale"
    d._pulse("app", "tick")
    d._pulse("app", "start")
    d._pulse("app", "stop")
    assert [r["event"] for r in d.snapshot()["events"]] == [
        "service_start", "heartbeat_gap", "previous_stop_unconfirmed", "service_start", "service_stop"]
    assert d.snapshot()["services"]["app"]["state"] == "stopped"


def test_app_fault_and_db_outage_have_no_private_values(tmp_path, monkeypatch):
    app = FastAPI()
    app.add_middleware(d.IncidentMiddleware, service="app")

    @app.get("/fail/{name}")
    def fail(name):
        raise RuntimeError("sensitive")

    @app.get("/healthz")
    def fail_health():
        raise HTTPException(503, "sensitive")

    with TestClient(app, raise_server_exceptions=False) as client:
        assert client.get("/fail/sensitive?q=sensitive").status_code == 500
        assert client.get("/healthz").status_code == 503
    data = d.snapshot()
    assert data["errors"] == 2 and "sensitive" not in json.dumps(data)
    assert data["events"][1]["location"] == "/fail/{name}"
    assert data["events"][2]["event"] == "http_503"
    monkeypatch.setenv("DIAGNOSTICS_DIR", str(tmp_path / "missing"))
    with TestClient(app, raise_server_exceptions=False) as client:
        assert client.get("/healthz").status_code == 503
    with pytest.raises(d.UNAVAILABLE):
        d.snapshot()
