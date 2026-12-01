"""A5: sartname §8'de otomatik testi eksik kalan maddeler + kabul matrisinin dogrulugu.

Host betikleri YALNIZ gecici test konteynerinde calistirilir (root + sahte `docker`); gelistirici
makinesinde atlanir."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from adapters.grype import parse_report as parse_grype  # noqa: E402
from core.host_collector import CollectorError, parse_collector_output  # noqa: E402
from core.image_refs_parser import normalize_image_reference, parse_image_file  # noqa: E402
from core.runtime_modules import upstream_version  # noqa: E402
from orchestrator.registry import _classify_stderr  # noqa: E402

HOST_DIR = ROOT / "deploy" / "host-collector"

# --- ReDoS: guvenilmeyen uzun/sinsi metin dogrusal surede islenmeli ----------------------------------

_BOMBS = [
    "a" * 200_000 + "!", "a/" * 100_000 + "!", "a." * 100_000 + "@", "-" * 200_000 + "x", "1." * 100_000 + "a",
    "sha256:" + "a" * 200_000, "${" * 50_000, "a@sha256:" * 20_000, " " * 200_000 + "!", "A_1-" * 50_000 + "\u00e9",
]


def _bounded(fn, *args, seconds=1.0):
    started = time.perf_counter()
    try:
        fn(*args)
    except (CollectorError, ValueError):
        pass
    assert time.perf_counter() - started < seconds, fn.__name__


@pytest.mark.parametrize("index", range(len(_BOMBS)))
def test_adversarial_text_is_processed_in_bounded_time(index):
    bomb = _BOMBS[index]
    _bounded(normalize_image_reference, bomb)
    _bounded(parse_image_file, "Dockerfile", f"ARG A={bomb[:5000]}\nFROM {bomb[:60000]}\n".encode())
    _bounded(parse_image_file, "docker-compose.yml", f"services:\n  a:\n    image: {bomb[:60000]}\n".encode())
    _bounded(upstream_version, bomb, "dpkg")
    _bounded(_classify_stderr, bomb)
    head = "SCANNER-COLLECT 1\n[os-release]\nID=debian\nVERSION_ID=12\n[kernel]\n6.1\n[packages-dpkg]\n"
    line = f"{bomb[:1900]}\t1\tamd64\t{bomb[:20]}\t1\tii \tx\n"
    _bounded(parse_collector_output, (head + line * 200 + "[end]\n").encode())
    _bounded(parse_grype, bomb.encode())


# --- worker agsizligi -------------------------------------------------------------------------------


def test_worker_has_no_network_and_no_privileges():
    worker = yaml.safe_load((ROOT / "deploy" / "docker-compose.yml").read_text(encoding="utf-8"))["services"]["worker"]
    assert worker["network_mode"] == "none" and "networks" not in worker and "ports" not in worker
    assert worker["read_only"] is True and worker["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in worker["security_opt"]
    assert not any("secrets" in v for v in worker["volumes"])
    for name in ("trivy_db", "grype_db", "image_store"):
        assert any(v.startswith(f"{name}:") and v.endswith(":ro") for v in worker["volumes"]), name


# --- host betikleri: arguman / ortam enjeksiyonu ----------------------------------------------------

_SANDBOX = sys.platform.startswith("linux") and Path("/.dockerenv").exists() and getattr(os, "geteuid", lambda: 1)() == 0
sandbox_only = pytest.mark.skipif(not _SANDBOX, reason="yalniz gecici test konteynerinde (root)")


@pytest.fixture()
def fake_host(tmp_path):
    """Wrapper'i gercek yoluna kopyalar ve cagrilarini kaydeden sahte `docker` koyar."""
    wrapper, docker = Path("/usr/local/sbin/secscan-docker-list"), Path("/usr/local/bin/docker")
    if wrapper.exists() or docker.exists():
        pytest.skip("hedef yollar dolu")
    log = tmp_path / "calls.log"
    wrapper.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(HOST_DIR / "secscan-docker-list", wrapper)
    docker.write_text(
        "#!/bin/sh\n"
        f'{{ echo "ARGS $*"; env | sort; }} >>{log}\n'
        'case "$1" in\n  --version) echo "Docker version 1" ;;\n'
        '  ps) echo "$(printf \'a%.0s\' $(seq 64))"; echo "../etc/passwd"; echo \'; id\' ;;\n'
        '  *) exit 1 ;;\nesac\n', encoding="ascii")
    docker.chmod(0o755)
    wrapper.chmod(0o755)
    try:
        yield wrapper, log
    finally:
        wrapper.unlink(missing_ok=True)
        docker.unlink(missing_ok=True)


def _run(args, **env):
    return subprocess.run(args, capture_output=True, text=True, timeout=30, env={"PATH": "/usr/bin:/bin", **env})


@sandbox_only
@pytest.mark.parametrize("args", [["--sanitized", "x"], ["x"], ["--format", "{{json .}}"], ["; id"]])
def test_wrapper_rejects_every_argument(fake_host, args):
    wrapper, log = fake_host
    result = _run(["/bin/sh", str(wrapper), *args])
    assert result.returncode == 64 and result.stdout == "" and not log.exists()


@sandbox_only
def test_wrapper_ignores_injected_environment_and_never_passes_unvalidated_ids(fake_host, tmp_path):
    wrapper, log = fake_host
    evil = tmp_path / "evil"
    evil.mkdir()
    (evil / "docker").write_text(f"#!/bin/sh\ntouch {tmp_path}/hijacked\n", encoding="ascii")
    (evil / "docker").chmod(0o755)
    result = _run(["/bin/sh", str(wrapper)], DOCKER_HOST="tcp://attacker:2375", DOCKER_CONFIG="/tmp/x",
                  PATH=f"{evil}:/usr/bin:/bin", IFS="/", LD_PRELOAD="", ENV="/tmp/x")
    calls = log.read_text()
    assert result.returncode == 0 and "status=partial" in result.stdout
    assert not (tmp_path / "hijacked").exists(), "cagiranin PATH'i kullanilmaz"
    assert "attacker" not in calls and "DOCKER_HOST" not in calls and "DOCKER_CONFIG" not in calls
    commands = [line[5:] for line in calls.splitlines() if line.startswith("ARGS ")]
    assert all("passwd" not in c and "; id" not in c for c in commands), commands
    assert {c.split()[0] for c in commands} <= {"--version", "ps", "container", "image"}, commands
    assert not any(c.split()[0] in ("exec", "run", "stop", "restart", "pull", "save", "rm") for c in commands)


@sandbox_only
def test_collector_ignores_arguments_and_original_command():
    script = str(HOST_DIR / "secscan-collect")
    marker = "/tmp/a5-injected"
    plain = _run(["/bin/sh", script])
    injected = _run(["/bin/sh", script, "--help", f"; touch {marker}"], SSH_ORIGINAL_COMMAND=f"touch {marker}",
                    CMD_TIMEOUT="0", MAX_OUTPUT_BYTES="1", WRAPPER="/bin/id")
    assert plain.returncode == injected.returncode == 0 and not Path(marker).exists()
    assert injected.stdout.startswith("SCANNER-COLLECT 2") and injected.stdout.rstrip().endswith("[end]")
    assert plain.stdout.split("[packages-")[1].splitlines()[:20] == injected.stdout.split("[packages-")[1].splitlines()[:20]
    assert "uid=" not in injected.stdout


# --- kabul matrisi: referans verilen her test gercekten var -------------------------------------------


def test_acceptance_matrix_references_existing_tests():
    matrix = ROOT / "docs" / "ACCEPTANCE.md"
    referenced = set(re.findall(r"`(test_[A-Za-z0-9_]+)`", matrix.read_text(encoding="utf-8")))
    defined = set()
    for path in (ROOT / "tests").rglob("test_*.py"):
        defined |= set(re.findall(r"^def (test_[A-Za-z0-9_]+)", path.read_text(encoding="utf-8"), re.MULTILINE))
    assert len(referenced) >= 40
    assert sorted(referenced - defined) == []
