"""NetBox istemcisi (core/netbox_client.py) birim testleri -- httpx.MockTransport ile, gercek ag yok."""

from __future__ import annotations

import sys
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.netbox_client import NetboxError, check_connection, list_devices, list_virtual_machines, search_servers  # noqa: E402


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
    assert devices[0] == {"id": 1, "kind": "device", "name": "web-01", "ip": "10.0.0.5", "site": "dc1", "role": "server",
                          "status": "Active"}
    assert devices[1]["ip"] == "" and devices[1]["role"] == "server" and devices[1]["status"] == "-"


def test_list_devices_raises_netbox_error_on_invalid_json():
    def handler(request):
        return httpx.Response(200, text="not json")

    with pytest.raises(NetboxError):
        list_devices("https://netbox.example", "abc123", http_client=_client(handler))


def _netbox(devices=None, vms=None, fail=()):
    """`fail`: 403 donecek uc noktalar ('devices' / 'vms')."""
    def handler(request):
        kind = "vms" if request.url.path == "/api/virtualization/virtual-machines/" else "devices"
        assert request.url.path in ("/api/dcim/devices/", "/api/virtualization/virtual-machines/")
        if kind in fail:
            return httpx.Response(403)
        return httpx.Response(200, json={"results": (vms if kind == "vms" else devices) or []})
    return _client(handler)


def test_list_virtual_machines_uses_cluster_when_no_site():
    vms = [{"id": 7, "name": "lab-ubuntu", "primary_ip": {"address": "192.168.56.101/24"}, "site": None,
            "cluster": {"name": "lab-virtualbox"}, "role": {"name": "Server"}, "status": {"label": "Active"}}]
    out = list_virtual_machines("https://netbox.example", "k", http_client=_netbox(vms=vms))
    assert out == [{"id": 7, "kind": "vm", "name": "lab-ubuntu", "ip": "192.168.56.101", "site": "lab-virtualbox (küme)",
                    "role": "Server", "status": "Active"}]


def test_search_servers_merges_devices_and_vms_sorted_by_name():
    client = _netbox(devices=[{"id": 1, "name": "web-01"}], vms=[{"id": 2, "name": "Api-vm"}, {"id": 3, "name": "zeta-vm"}])
    items, warnings = search_servers("https://netbox.example", "k", q="x", http_client=client)
    assert [(i["name"], i["kind"]) for i in items] == [("Api-vm", "vm"), ("web-01", "device"), ("zeta-vm", "vm")]
    assert warnings == []


def test_search_servers_warns_instead_of_silently_dropping_unreadable_vms():
    items, warnings = search_servers("https://netbox.example", "k", http_client=_netbox(devices=[{"id": 1, "name": "web-01"}],
                                                                                        fail=("vms",)))
    assert [i["name"] for i in items] == ["web-01"]
    assert len(warnings) == 1 and warnings[0].startswith("Sanal makineler") and "eksik" in warnings[0]


def test_search_servers_raises_when_nothing_is_readable():
    with pytest.raises(NetboxError):
        search_servers("https://netbox.example", "k", http_client=_netbox(fail=("devices", "vms")))
