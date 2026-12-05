"""NetBox istemcisi (core/netbox_client.py) birim testleri -- httpx.MockTransport ile, gercek ag yok."""

from __future__ import annotations

import sys
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.netbox_client import NetboxError, check_connection, list_devices  # noqa: E402


def _client(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_check_connection_ok_with_authorization_header():
    def handler(request):
        assert request.headers["Authorization"] == "Token abc123"
        assert request.url.path == "/api/status/"
        return httpx.Response(200, json={"netbox-version": "4.0"})

    check_connection("https://netbox.example", "abc123", http_client=_client(handler))


def test_check_connection_raises_netbox_error_on_http_error():
    def handler(request):
        return httpx.Response(401)

    with pytest.raises(NetboxError):
        check_connection("https://netbox.example", "bad", http_client=_client(handler))


def test_list_devices_sends_query_and_normalizes_fields():
    def handler(request):
        assert request.url.params["q"] == "web"
        return httpx.Response(200, json={"results": [
            {"id": 1, "name": "web-01", "primary_ip": {"address": "10.0.0.5/24"}, "site": {"name": "dc1"},
             "role": {"name": "server"}, "status": {"label": "Active"}},
            {"id": 2, "name": "web-02", "primary_ip": None, "site": None, "device_role": {"name": "server"}, "status": None},
        ]})

    # Sondaki "/" normalize edilmeli (cift slash gitmemeli).
    devices = list_devices("https://netbox.example/", "abc123", q="web", http_client=_client(handler))
    assert devices[0] == {"id": 1, "name": "web-01", "ip": "10.0.0.5", "site": "dc1", "role": "server", "status": "Active"}
    assert devices[1]["ip"] == "" and devices[1]["role"] == "server" and devices[1]["status"] == "-"


def test_list_devices_raises_netbox_error_on_invalid_json():
    def handler(request):
        return httpx.Response(200, text="not json")

    with pytest.raises(NetboxError):
        list_devices("https://netbox.example", "abc123", http_client=_client(handler))
