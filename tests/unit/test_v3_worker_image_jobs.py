"""V3-2: worker'in 'trivy_image_sbom' / 'trivy_sbom_match' isleri -- girdi dogrulama + TAM komut satiri
(sahte trivy ikilisi komut satirini kaydeder). Gercek Trivy ile dogrulama: E2E (docs/VERIFIED_FACTS.md V3-2)."""

import json
import stat
from pathlib import Path

import pytest

from core.worker_protocol import (
    DONE_FILENAME, INPUT_DIRNAME, WorkerJob, clear_staging, read_result, stage_input_file, write_job,
)
from worker.main import process_one_job


@pytest.fixture()
def env(tmp_path):
    staging, images, dbroot = tmp_path / "stg", tmp_path / "images", tmp_path / "trivy_db"
    for d in (staging, images, dbroot):
        d.mkdir()
    argsfile = tmp_path / "args.json"
    fake = tmp_path / "trivy"
    fake.write_text(f"""#!/usr/bin/env python3
import json, sys
open({str(argsfile)!r}, "w").write(json.dumps(sys.argv[1:]))
sys.stdout.write('{{"ok": true}}')
""")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    clear_staging(staging)
    return staging, images, dbroot, str(fake), argsfile


def _run(env, job, input_content=None):
    staging, images, dbroot, fake, _ = env
    if input_content is not None:
        stage_input_file(staging, job.input_filename, input_content)
    write_job(staging, job)
    process_one_job(staging, "/unused", "/unused", trivy_binary_path=fake, image_store_dir=str(images), trivy_db_dir=str(dbroot))
    assert (staging / DONE_FILENAME).exists()
    return read_result(staging)


def test_image_sbom_job_runs_exact_inventory_only_command(env):
    staging, images, dbroot, fake, argsfile = env
    (images / ("a" * 64)).mkdir()
    res = _run(env, WorkerJob("j1", "trivy_image_sbom", image_dir="a" * 64))
    assert res.exit_code == 0
    args = json.loads(argsfile.read_text())
    assert args[:3] == ["image", "--input", str(images / ("a" * 64))]
    assert args[args.index("--format") + 1] == "cyclonedx"
    assert args[args.index("--scanners") + 1] == ""  # envanter: hicbir tarayici (secret/misconfig/vuln) YOK
    assert args[args.index("--cache-backend") + 1] == "memory"
    for needed in ("--skip-db-update", "--offline-scan", "--disable-telemetry", "--skip-java-db-update", "--no-progress"):
        assert needed in args
    assert "--image-config-scanners" not in args and "--secret-config" not in args


@pytest.mark.parametrize("bad", [None, "", "../etc", "a/b", "A" * 64, "g" * 64, "a" * 15, "a" * 65, "a" * 64 + "/../x", "-rf", "a b"])
def test_image_sbom_job_rejects_bad_image_dir_without_running_trivy(env, bad):
    staging, images, dbroot, fake, argsfile = env
    res = _run(env, WorkerJob("j", "trivy_image_sbom", image_dir=bad))
    assert res.exit_code == -8 and not argsfile.exists()


def test_image_sbom_job_missing_dir_reports_without_running_trivy(env):
    staging, images, dbroot, fake, argsfile = env
    res = _run(env, WorkerJob("j", "trivy_image_sbom", image_dir="b" * 64))
    assert res.exit_code == -5 and not argsfile.exists()


def test_sbom_match_runs_vuln_only_offline_with_versioned_readonly_db(env):
    staging, images, dbroot, fake, argsfile = env
    (dbroot / "v-123456789" / "db").mkdir(parents=True)
    (dbroot / "v-123456789" / "db" / "trivy.db").write_bytes(b"x")
    res = _run(env, WorkerJob("j", "trivy_sbom_match", input_filename="sbom.cdx.json", db_version="v-123456789"), b"{}")
    assert res.exit_code == 0
    args = json.loads(argsfile.read_text())
    assert args[0] == "sbom" and args[1].endswith("/input/sbom.cdx.json")
    assert args[args.index("--scanners") + 1] == "vuln"
    assert args[args.index("--format") + 1] == "json"
    assert args[args.index("--cache-dir") + 1] == str(dbroot / "v-123456789")
    assert args[args.index("--cache-backend") + 1] == "memory"
    assert "--skip-check-update" not in args  # `trivy sbom` kabul etmez (V3-0)
    for needed in ("--skip-db-update", "--offline-scan", "--disable-telemetry"):
        assert needed in args


@pytest.mark.parametrize("bad", [None, "", "../x", "v-1/../../etc", "-x", "a b", "x" * 80, ".hidden"])
def test_sbom_match_rejects_bad_db_version(env, bad):
    staging, images, dbroot, fake, argsfile = env
    res = _run(env, WorkerJob("j", "trivy_sbom_match", input_filename="sbom.cdx.json", db_version=bad), b"{}")
    assert res.exit_code == -8 and not argsfile.exists()


def test_sbom_match_missing_db_reports_without_running_trivy(env):
    staging, images, dbroot, fake, argsfile = env
    res = _run(env, WorkerJob("j", "trivy_sbom_match", input_filename="sbom.cdx.json", db_version="v-999999999"), b"{}")
    assert res.exit_code == -7 and not argsfile.exists()


def test_sbom_match_without_input_file_fails_cleanly(env):
    staging, images, dbroot, fake, argsfile = env
    res = _run(env, WorkerJob("j", "trivy_sbom_match", input_filename="sbom.cdx.json", db_version="v-123456789"))
    assert res.exit_code == -3 and not argsfile.exists()
