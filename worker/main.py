"""Worker ana loop'u (master_prompt.md 5 "Worker izolasyonu", 3.4).

network_mode: none icinde calisir; SADECE staging dizinini okur/yazar ve
pinli osv-scanner binary'sini calistirir. Baska hicbir ag/islem yoktur.
Repo icerigi/scanner ciktisi guvenilmeyen girdidir -- bu yuzden burada
SADECE run() cagrilir, parse/dogrulama orchestrator'da (ingest) yapilir.
"""

from __future__ import annotations

import logging
import os
import time
from pathlib import Path

import json

from adapters.gitleaks import run as run_gitleaks
from adapters.osv_scanner import run as run_osv_scanner
from adapters.trivy import parse_inventory, run_inventory
from core.lockfile_parser import PARSERS
from core.logging_setup import configure_logging
from core.worker_protocol import (
    INPUT_DIRNAME,
    is_job_ready,
    read_job,
    write_result,
)

LOG = logging.getLogger(__name__)

POLL_INTERVAL_SECONDS = float(os.environ.get("WORKER_POLL_INTERVAL_SECONDS", "0.5"))
SCAN_TIMEOUT_SECONDS = int(os.environ.get("WORKER_SCAN_TIMEOUT_SECONDS", "120"))
GITLEAKS_SCAN_TIMEOUT_SECONDS = int(os.environ.get("WORKER_GITLEAKS_TIMEOUT_SECONDS", "300"))
ALLOWED_DB_PROFILES = {"canary"}
TRIVY_CACHE_DIR = os.environ.get("TRIVY_CACHE_DIR", "/tmp/trivy-cache")  # worker rootfs salt-okunur; /tmp tmpfs


def process_one_job(
    staging_dir: Path, binary_path: str, db_cache_dir: str,
    gitleaks_binary_path: str = "/usr/local/bin/gitleaks",
    git_mirrors_dir: str = "/mirrors",
    trivy_binary_path: str = "/usr/local/bin/trivy",
) -> None:
    job = read_job(staging_dir)
    LOG.info("Is alindi: job_id=%s job_kind=%s", job.job_id, job.job_kind)

    if job.job_kind == "secret_scan":
        mirror_path = Path(git_mirrors_dir) / (job.mirror_subdir or "")
        if not mirror_path.is_dir():
            LOG.error("Mirror dizini bulunamadi: %s", mirror_path)
            write_result(staging_dir, exit_code=-5, stdout=b"", stderr=b"mirror dir missing")
            return
        output_dir = staging_dir / "output"
        output_dir.mkdir(parents=True, exist_ok=True)
        report_path = output_dir / "gitleaks_report.json"
        result = run_gitleaks(
            binary_path=gitleaks_binary_path, repo_mirror_path=str(mirror_path),
            report_path=str(report_path), log_opts=job.log_opts, timeout_seconds=GITLEAKS_SCAN_TIMEOUT_SECONDS,
        )
        LOG.info("Is tamamlandi: job_id=%s exit_code=%s", job.job_id, result.exit_code)
        write_result(staging_dir, exit_code=result.exit_code, stdout=result.report_json or b"", stderr=result.stderr)
        return

    target_path = staging_dir / INPUT_DIRNAME / job.input_filename
    if not target_path.is_file():
        LOG.error("Girdi dosyasi bulunamadi: %s", target_path)
        write_result(staging_dir, exit_code=-3, stdout=b"", stderr=b"input file missing")
        return

    if job.job_kind == "osv_scan":
        effective_db_dir = db_cache_dir
        if job.db_profile:
            if job.db_profile not in ALLOWED_DB_PROFILES:
                write_result(staging_dir, exit_code=-6, stdout=b"", stderr=b"unknown db_profile")
                return
            effective_db_dir = str(Path(db_cache_dir) / job.db_profile)
        result = run_osv_scanner(
            binary_path=binary_path,
            target_path=str(target_path),
            db_cache_dir=effective_db_dir,
            timeout_seconds=SCAN_TIMEOUT_SECONDS,
        )
        LOG.info("Is tamamlandi: job_id=%s exit_code=%s", job.job_id, result.exit_code)
        write_result(staging_dir, exit_code=result.exit_code, stdout=result.stdout, stderr=result.stderr)
        return

    if job.job_kind == "lockfile_parse" and job.lockfile_type == "trivy":
        # V3-1 hibrit Hat A: kendi ayristiricisi olmayan lockfile turleri
        # (pnpm-lock.yaml, requirements.txt, uv.lock) icin Trivy ENVANTERI.
        # Girdi dizininde yalnizca bu is'in tek dosyasi bulunur (clear_staging).
        result = run_inventory(
            trivy_binary_path, str(staging_dir / INPUT_DIRNAME), TRIVY_CACHE_DIR, timeout_seconds=SCAN_TIMEOUT_SECONDS
        )
        if result.exit_code != 0:
            LOG.error("Trivy envanter hatasi: exit=%s", result.exit_code)
            write_result(staging_dir, exit_code=result.exit_code if result.exit_code > 0 else 1, stdout=b"[]", stderr=result.stderr)
            return
        try:
            payload = json.dumps(parse_inventory(result.stdout)).encode("utf-8")
        except ValueError as exc:
            write_result(staging_dir, exit_code=1, stdout=b"[]", stderr=str(exc).encode("utf-8"))
            return
        LOG.info("Is tamamlandi: job_id=%s trivy_envanter", job.job_id)
        write_result(staging_dir, exit_code=0, stdout=payload, stderr=b"")
        return

    if job.job_kind == "lockfile_parse":
        # master_prompt.md 3.2.6: repo icerigi guvenilmeyen girdidir, parse
        # burada (worker, izole) yapilir -- orchestrator sadece sonucu okur.
        parser = PARSERS.get(job.lockfile_type or "")
        if parser is None:
            LOG.error("Bilinmeyen lockfile_type: %s", job.lockfile_type)
            write_result(staging_dir, exit_code=-4, stdout=b"[]", stderr=f"unknown lockfile_type: {job.lockfile_type}".encode())
            return
        try:
            content = target_path.read_bytes()
            components = parser(content)
            payload = json.dumps(
                [
                    {
                        "ecosystem": c.ecosystem, "name": c.name, "version": c.version,
                        "scope": c.scope, "relation": c.relation, "purl": c.purl,
                    }
                    for c in components
                ]
            ).encode("utf-8")
            LOG.info("Is tamamlandi: job_id=%s bilesen_sayisi=%d", job.job_id, len(components))
            write_result(staging_dir, exit_code=0, stdout=payload, stderr=b"")
        except Exception as exc:  # noqa: BLE001 - parse hatasi sanity gate'e PARTIAL olarak gider
            LOG.exception("lockfile_parse basarisiz: job_id=%s", job.job_id)
            write_result(staging_dir, exit_code=1, stdout=b"[]", stderr=str(exc).encode("utf-8"))
        return

    LOG.error("Bilinmeyen job_kind: %s", job.job_kind)
    write_result(staging_dir, exit_code=-2, stdout=b"", stderr=f"unknown job_kind: {job.job_kind}".encode())


def main() -> None:
    configure_logging("worker", os.environ.get("LOG_LEVEL", "INFO"))

    staging_dir = Path(os.environ.get("STAGING_DIR", "/staging"))
    db_cache_dir = os.environ.get("DB_CACHE_DIR", "/dbs")
    binary_path = os.environ.get("OSV_SCANNER_BINARY", "/usr/local/bin/osv-scanner")
    gitleaks_binary_path = os.environ.get("GITLEAKS_BINARY", "/usr/local/bin/gitleaks")
    git_mirrors_dir = os.environ.get("GIT_MIRRORS_DIR", "/mirrors")
    trivy_binary_path = os.environ.get("TRIVY_BINARY", "/usr/local/bin/trivy")

    LOG.info("Worker basladi (staging=%s, db_cache=%s, mirrors=%s)", staging_dir, db_cache_dir, git_mirrors_dir)
    while True:
        try:
            if is_job_ready(staging_dir):
                process_one_job(staging_dir, binary_path, db_cache_dir, gitleaks_binary_path, git_mirrors_dir, trivy_binary_path)
        except Exception:  # noqa: BLE001 - bir is'in hatasi worker'i durdurmamali
            LOG.exception("Is islenirken beklenmeyen hata")
        time.sleep(POLL_INTERVAL_SECONDS)


if __name__ == "__main__":
    main()
