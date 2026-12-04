"""V3-2 duzeltmesi: tek slotlu staging dizini thread'ler arasi serilestirilmeli.

Sahte worker: staging'deki girdiyi okuyup AYNEN sonuca yansitir. Eszamanli N cagiran,
KENDI girdisinin sonucunu almali (kilitsizken birbirinin job/cikti dosyalarini ezerdi)."""

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from core.worker_protocol import INPUT_DIRNAME, is_job_ready, read_job, write_result
from orchestrator.extraction import run_lockfile_parse_job


def _fake_worker(staging, stop):
    while not stop.is_set():
        if is_job_ready(staging):
            try:
                job = read_job(staging)
                content = (staging / INPUT_DIRNAME / job.input_filename).read_bytes().decode()
            except (FileNotFoundError, json.JSONDecodeError, KeyError):
                time.sleep(0.001)
                continue
            time.sleep(0.005)  # is suresi: yaris penceresini genisletir
            payload = [{"ecosystem": "npm", "name": content, "version": "1", "scope": "prod", "relation": "direct", "purl": None}]
            write_result(staging, exit_code=0, stdout=json.dumps(payload).encode(), stderr=b"")
        time.sleep(0.001)


def test_concurrent_callers_never_see_each_others_results(tmp_path):
    stop = threading.Event()
    worker = threading.Thread(target=_fake_worker, args=(tmp_path, stop), daemon=True)
    worker.start()
    try:
        def call(i):
            _, comps = run_lockfile_parse_job(tmp_path, "package-lock.json", "npm", f"caller-{i}".encode(), timeout_seconds=30)
            return i, comps[0]["name"]

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(call, range(40)))
    finally:
        stop.set()
        worker.join(timeout=2)
    assert all(name == f"caller-{i}" for i, name in results)


def test_lock_is_reentrant_for_nested_calls():
    from core.worker_protocol import STAGING_LOCK, serialized_staging

    @serialized_staging
    def inner():
        return 1

    @serialized_staging
    def outer():
        return inner() + 1

    assert outer() == 2
    assert STAGING_LOCK.acquire(blocking=False)  # birakilmis olmali
    STAGING_LOCK.release()
