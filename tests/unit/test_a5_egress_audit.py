"""A5: dis trafik denetcisi sizintiyi gercekten yakaliyor mu; yeni bir dis istek noktasi denetimsiz kalmiyor mu."""

from __future__ import annotations

import ast
import base64
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from tools.egress_audit import analyze, render  # noqa: E402
from tools.egress_audit_driver import CANARIES, CONFIG_BYTES, MANIFEST_BYTES, spec  # noqa: E402

SPEC = spec(["api.github.com", "github.com", "grype.anchore.io"])
OK_SPEC = {**SPEC, "must_reach": [], "expected_names": {}}
HOSTNAME = CANARIES["host"][0]


def _flow(host="grype.anchore.io", url=None, headers=None, body="", method="GET"):
    return {"host": host, "method": method, "url": url or f"https://{host}/db", "headers": headers or {}, "body": body}


def _types(flows, spec_=OK_SPEC):
    return {(v["type"], v.get("category")) for v in analyze(flows, spec_)["violations"]}


def test_clean_download_passes_and_unlisted_domain_fails():
    assert analyze([_flow()], OK_SPEC)["passed"]
    assert _types([_flow(host="api.osv.dev")]) == {("domain_not_allowed", None)}


@pytest.mark.parametrize("flow", [
    _flow(url=f"https://grype.anchore.io/q?h={HOSTNAME.upper()}"),
    _flow(body=f'{{"pkg":"{CANARIES["package"][0]}"}}', method="POST"),
    _flow(url="https://grype.anchore.io/" + CANARIES["image"][0].replace("/", "%2F")),
    _flow(headers={"User-Agent": f"scanner/{CANARIES['container'][0]}"}),
    _flow(headers={"Authorization": "Basic " + base64.b64encode(f"u:{HOSTNAME}".encode()).decode()}),
    _flow(body="x=" + base64.b64encode(f"abc{CANARIES['user'][0]}xyz".encode()).decode(), method="POST"),
])
def test_leaked_name_is_detected_in_every_encoding(flow):
    assert {t for t, _ in _types([flow])} == {"name_leak"}


def test_names_are_allowed_only_to_their_owner():
    repo = CANARIES["repo"][1]
    assert analyze([_flow(host="api.github.com", url=f"https://api.github.com/repos/o/{repo}")], OK_SPEC)["passed"]
    assert _types([_flow(url=f"https://grype.anchore.io/{repo}")]) == {("name_leak", "repo")}
    # sunucu/paket adi kod barindirmaya da gidemez
    assert _types([_flow(host="api.github.com", body=HOSTNAME)]) == {("name_leak", "host")}


def test_missing_target_or_silent_detector_fails_the_audit():
    result = analyze([_flow()], SPEC)
    assert not result["passed"] and result["missing_targets"] and result["blind_checks"]
    assert "KALDI" in render(result, 1)


def test_fake_registry_and_driver_serve_the_same_manifest():
    tree = ast.parse((ROOT / "deploy" / "egress-audit" / "addon.py").read_text(encoding="utf-8"))
    wanted = [n for n in tree.body if isinstance(n, ast.Assign) and n.targets[0].id in ("CONFIG_BYTES", "MANIFEST_BYTES")]
    scope: dict = {}
    exec("import hashlib, json\n" + "\n".join(ast.unparse(n) for n in wanted), scope)  # noqa: S102 -- depo kodu
    assert scope["CONFIG_BYTES"] == CONFIG_BYTES and scope["MANIFEST_BYTES"] == MANIFEST_BYTES


def test_driver_refuses_to_run_outside_the_isolated_audit(monkeypatch):
    result = subprocess.run([sys.executable, "-m", "tools.egress_audit_driver"], cwd=ROOT, capture_output=True, text=True,
                            timeout=60, env={"PATH": "/usr/bin:/bin"})
    assert result.returncode == 2 and "reddedildi" in result.stderr


def test_every_outbound_call_site_is_known_to_the_audit():
    """Yeni bir modul ag kutuphanesi kullanirsa: denetim surucusune akis ekle, sonra bu listeyi guncelle."""
    audited = {
        "core/notifications.py", "orchestrator/connections.py", "orchestrator/discovery.py", "orchestrator/extraction.py", "orchestrator/github_auth.py",
        "orchestrator/image_refs.py", "orchestrator/main.py", "orchestrator/manifest_extract.py", "orchestrator/mirror.py",
        "orchestrator/owner_sync.py",
        "orchestrator/refs.py", "orchestrator/sync.py", "orchestrator/triggers.py",
    }
    # EGRESS_REPORT.md A5'te "denetim disi" olarak aciklananlar.
    outside = {
        "app/routes_notifications.py", "core/netbox_client.py",
        "watchdog/main.py", "tools/dependabot_compare.py", "tools/send_test_email.py",
    }
    pattern = re.compile(r"^\s*(?:import|from)\s+(?:httpx|requests|smtplib|aiohttp|urllib3|urllib\.request|http\.client)\b",
                         re.MULTILINE)
    found = set()
    for top in ("adapters", "app", "core", "executor", "orchestrator", "sshgate", "tools", "watchdog", "worker"):
        for path in (ROOT / top).rglob("*.py"):
            if pattern.search(path.read_text(encoding="utf-8")):
                found.add(path.relative_to(ROOT).as_posix())
    assert found == audited | outside
