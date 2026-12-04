"""Yalin `docker compose up` yalniz platform servislerini baslatmali (yedek / geri yukleme / test degil)."""

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]


def test_only_platform_services_start_by_default():
    services = yaml.safe_load((ROOT / "deploy" / "docker-compose.yml").read_text(encoding="utf-8"))["services"]
    default = {name for name, spec in services.items() if not spec.get("profiles")}
    assert default == {"postgres", "migrate", "watchdog", "app", "orchestrator", "worker", "ssh-gate", "executor"}
    for name in default:  # varsayilan bir servis profilli bir servise bagimli olamaz
        assert not set(services[name].get("depends_on") or {}) - default, name
