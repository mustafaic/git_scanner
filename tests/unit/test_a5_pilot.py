"""A5: pilot olcum betigi + etki raporu + dogruluk puanlamasi."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from tools.impact_report import main as impact_main, parse_samples, phases, render  # noqa: E402

SCRIPT = ROOT / "deploy" / "host-collector" / "pilot-check.sh"


def _csv(start=1000, end=2000, step=5, busy=(1500, 1520)):
    lines = ["# secscan-pilot-sample 1 cpus=4", "epoch,load1,load5,load15,iowait_pct"]
    for t in range(start, end + 1, step):
        inside = busy[0] < t <= busy[1]
        lines.append(f"{t},{3.0 if inside else 1.0},1.0,1.0,{9.5 if inside else 0.5}")
    return "\n".join(lines) + "\n"


def test_samples_are_split_into_before_during_after():
    cpus, rows = parse_samples(_csv() + "junk\n1,2,3\nnan,1,1,1,1\n-5,1,1,1,1\n")
    assert cpus == 4 and len(rows) == 201
    result = phases(rows, (1500, 1520), 5)
    assert result["during"]["load1"] == (3.0, 3.0) and result["during"]["n"] == 4
    assert result["before"]["load1"] == (1.0, 1.0) and result["after"]["iowait_pct"] == (0.5, 0.5)
    text = render(rows, [(1500, 1520)], cpus)
    assert "sırasında" in text and "9.50 / 9.50" in text and "1 / 1" in text and "çıkarılamaz" not in text


def test_missing_phase_and_short_collection_are_stated_not_hidden():
    _, rows = parse_samples(_csv(start=1500, end=1600))
    text = render(rows, [(1499, 1500)], None)  # ornekleme toplama basladiktan sonra acilmis
    assert "0 / 1" in text and "çıkarılamaz" in text and "aralığından kısa" in text
    with pytest.raises(ValueError):
        render(rows[:1], [(1, 2)], None)


def test_impact_cli_with_manual_window_and_clock_skew(tmp_path, capsys):
    samples = tmp_path / "s.csv"
    samples.write_text(_csv(), encoding="utf-8")
    assert impact_main(["--samples", str(samples), "--window", "1400:20", "--skew", "120"]) == 0
    assert "9.50" in capsys.readouterr().out
    assert impact_main(["--samples", str(samples), "--window", "99999:5"]) == 1


def test_pilot_script_is_read_only_and_lf():
    raw = SCRIPT.read_bytes()
    assert b"\r" not in raw
    code = "\n".join(l for l in raw.decode().splitlines() if not l.lstrip().startswith("#"))
    for forbidden in (" > /", ">>", "-delete", " rm ", "mkdir", "touch ", "docker exec", "docker run", "docker stop", "apt", "dnf "):
        assert forbidden not in code.replace(">/dev/null", "").replace("2>/dev/null", ""), forbidden


@pytest.mark.skipif(not sys.platform.startswith("linux") or not shutil.which("find"), reason="Linux gerekli")
def test_pilot_script_runs_from_stdin_and_rejects_bad_input():
    def run(*args):
        return subprocess.run(["/bin/sh", "-s", *args], input=SCRIPT.read_text(), capture_output=True, text=True, timeout=120)

    sample = run("sample", "2", "1")
    cpus, rows = parse_samples(sample.stdout)
    assert sample.returncode == 0 and cpus and len(rows) == 2
    for bad in (("footprint", "1;id"), ("footprint", "1", "a b"), ("sample", "0", "0"), ("nope",)):
        assert run(*bad).returncode == 64, bad
    missing = run("footprint", "1", "no-such-user")
    assert missing.returncode == 1 and "[error]" in missing.stdout
    if os.geteuid() == 0:
        clean = run("footprint", str(int(time.time()) + 5), "nobody")
        assert clean.returncode == 0 and clean.stdout.rstrip().endswith("[end]")
