"""Worker'a TEK bir is verip sonucunu bekleyen genel yardimci (V3-2 imaj isleri).
Tek slotlu staging dizini oldugundan butun sira `serialized_staging` kilidi altindadir."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Optional

from core.worker_protocol import (
    WorkerJob,
    WorkerResult,
    clear_staging,
    is_result_ready,
    read_result,
    serialized_staging,
    stage_input_file,
    write_job,
)

POLL_INTERVAL_SECONDS = 0.3


@serialized_staging
def run_worker_job(
    staging_dir: Path, job: WorkerJob, input_content: Optional[bytes] = None, timeout_seconds: int = 120
) -> WorkerResult:
    """`input_content` verilirse `job.input_filename` adiyla staging/input'a yazilir.
    Zaman asiminda RuntimeError; staging her durumda temizlenir."""
    clear_staging(staging_dir)
    try:
        if input_content is not None:
            stage_input_file(staging_dir, job.input_filename, input_content)
        write_job(staging_dir, job)
        deadline = time.monotonic() + timeout_seconds
        while time.monotonic() < deadline:
            if is_result_ready(staging_dir):
                return read_result(staging_dir)
            time.sleep(POLL_INTERVAL_SECONDS)
        raise RuntimeError(f"Worker {job.job_kind} zaman asimi")
    finally:
        clear_staging(staging_dir)
