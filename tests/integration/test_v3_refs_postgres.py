"""R2 ek branch/tag taramasi testleri (gercek Postgres + sahte GitHub transport'u).

Hat A GERCEK worker.process_one_job ile (lockfile_parse, stdlib ayristirici)
calisir; osv_scan icin gercek osv-scanner ile uretilmis golden cikti doner.
Sahte GitHub: httpx.MockTransport (tree/blob/branches/tags)."""

from __future__ import annotations

import base64
import json
import os
import sys
import threading
import time
from pathlib import Path

import httpx
import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.models import DEFAULT_REF, ComponentSnapshot, Finding, RepoRef, Repository  # noqa: E402
from core.worker_protocol import is_job_ready, read_job, write_result  # noqa: E402
from orchestrator.extraction import extract_repository  # noqa: E402
from orchestrator.matching import run_immediate_match  # noqa: E402
from orchestrator.refs import RefInfo, list_candidate_refs, parse_patterns, select_refs, sync_repo_refs  # noqa: E402
from worker.main import process_one_job  # noqa: E402

DATABASE_URL = os.environ.get("DATABASE_URL")
pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="DATABASE_URL ayarli degil (gercek Postgres gerekir)")

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "osv_scanner"
LOCK_VULN = (FIXTURES / "npm_lodash_package-lock.json").read_bytes()
LOCK_CLEAN = json.dumps({"lockfileVersion": 3, "packages": {"": {"name": "x"}}}).encode()
OSV_VULN = (FIXTURES / "golden_npm_lodash_output.json").read_bytes()
OSV_CLEAN = (FIXTURES / "golden_npm_clean_output.json").read_bytes()


class _FakeAuth:
    def get_token(self):
        return "test-token"


class _Worker(threading.Thread):
    """lockfile_parse -> GERCEK worker kodu; osv_scan -> `osv_output` (degistirilebilir)."""

    def __init__(self, staging):
        super().__init__(daemon=True)
        self.staging, self.osv_output, self.osv_exit, self._s = staging, OSV_VULN, 1, threading.Event()

    def run(self):
        while not self._s.is_set():
            if is_job_ready(self.staging):
                job = read_job(self.staging)
                if job.job_kind == "osv_scan":
                    write_result(self.staging, exit_code=self.osv_exit, stdout=self.osv_output, stderr=b"")
                else:
                    process_one_job(self.staging, "/unused", "/unused")
            time.sleep(0.05)

    def stop(self):
        self._s.set()


def _github(trees: dict, blobs: dict, branches=None, tags=None) -> httpx.Client:
    """trees: {git_ref: [(path, blob_sha)]}, blobs: {sha: bytes}."""
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if "/git/trees/" in path:
            ref = path.split("/git/trees/", 1)[1]
            if ref not in trees:
                return httpx.Response(404)
            return httpx.Response(200, json={"tree": [{"type": "blob", "mode": "100644", "path": p, "sha": s} for p, s in trees[ref]], "truncated": False})
        if "/git/blobs/" in path:
            sha = path.rsplit("/", 1)[1]
            return httpx.Response(200, json={"encoding": "base64", "content": base64.b64encode(blobs[sha]).decode()})
        if path.endswith("/branches"):
            return httpx.Response(200, json=branches or [])
        if path.endswith("/tags"):
            return httpx.Response(200, json=tags or [])
        return httpx.Response(404)
    return httpx.Client(transport=httpx.MockTransport(handler))


@pytest.fixture()
def engine():
    eng = create_engine(DATABASE_URL, future=True)
    yield eng
    eng.dispose()


@pytest.fixture(autouse=True)
def _clean(engine):
    with engine.begin() as conn:
        for t in ("finding_sources", "finding_events", "findings", "component_snapshots", "scan_runs", "repo_refs", "repositories"):
            conn.execute(text(f"DELETE FROM {t}"))
    yield


@pytest.fixture()
def worker(tmp_path):
    w = _Worker(tmp_path)
    w.start()
    yield w
    w.stop()


def _repo(session):
    r = Repository(github_repo_id=1, full_name="acme/r", owner="acme", name="r", default_branch="main",
                   visibility="private", archived=False, fork=False, is_active=True)
    session.add(r)
    session.commit()
    return r


def _scan(session, repo, worker, client, ref, baseline=False):
    run, changed = extract_repository(session, "https://api.github.com", _FakeAuth(), worker.staging, repo, http_client=client, ref=ref)
    session.commit()
    for path, (blob_sha, content) in changed.items():
        run_immediate_match(session, worker.staging, "/x", "/x", repo.github_repo_id, path, blob_sha, content,
                            db_is_fresh=True, is_baseline=baseline, ref=ref)
        session.commit()
    return run


# --- saf secim mantigi --------------------------------------------------------

def test_select_refs_matches_patterns_excludes_default_and_orders_tags_semantically():
    branches = [{"name": n, "commit": {"sha": f"s-{n}"}} for n in ("main", "release/1.0", "release/2.0", "feature/x", "production")]
    tags = [{"name": n, "commit": {"sha": f"t-{n}"}} for n in ("v0.9.0", "v0.10.0", "v0.2.0", "nightly")]
    got = select_refs(branches, tags, "main", parse_patterns("release/*, production"), 2, 10)
    assert [r.ref for r in got] == ["heads/release/1.0", "heads/release/2.0", "heads/production", "tags/v0.10.0", "tags/v0.9.0"]
    assert select_refs(branches, tags, "main", [], 0, 10) == []          # varsayilan KAPALI
    assert len(select_refs(branches, tags, "main", ["*"], 5, 3)) == 3     # repo basina ust sinir


def test_no_github_calls_when_extra_refs_disabled():
    calls = []
    client = httpx.Client(transport=httpx.MockTransport(lambda r: calls.append(r) or httpx.Response(500)))
    repo = Repository(github_repo_id=1, full_name="a/b", owner="a", name="b", default_branch="main", visibility="private")
    assert list_candidate_refs("https://api.github.com", _FakeAuth(), repo, [], 0, 10, http_client=client) == []
    assert calls == []


def test_sync_repo_refs_tracks_new_changed_and_dropped(engine):
    sf = sessionmaker(bind=engine, future=True, expire_on_commit=False)
    with sf() as s:
        _repo(s)
        a, b = RefInfo("heads/release/1", "branch", "sha1"), RefInfo("tags/v1", "tag", "sha2")
        assert {r.ref for r in sync_repo_refs(s, 1, [a, b])} == {a.ref, b.ref}
        for r in s.query(RepoRef).all():
            r.last_seen_sha = {"heads/release/1": "sha1", "tags/v1": "sha2"}[r.ref]
        s.commit()
        assert sync_repo_refs(s, 1, [a, b]) == []                                       # degisiklik yok
        moved = RefInfo("heads/release/1", "branch", "sha1-new")
        assert sync_repo_refs(s, 1, [moved]) == [moved]                                 # SHA degisti
        s.commit()
        assert {r.ref: r.active for r in s.query(RepoRef).all()} == {"heads/release/1": True, "tags/v1": False}


# --- (repo, ref) izolasyonu ---------------------------------------------------

def test_vulnerable_release_branch_produces_ref_scoped_findings_and_default_is_untouched(engine, worker):
    sf = sessionmaker(bind=engine, future=True, expire_on_commit=False)
    client = _github(
        trees={"main": [("package-lock.json", "clean")], "release/1.0": [("package-lock.json", "vuln")]},
        blobs={"clean": LOCK_CLEAN, "vuln": LOCK_VULN},
    )
    with sf() as s:
        repo = _repo(s)
        worker.osv_output, worker.osv_exit = OSV_CLEAN, 0
        _scan(s, repo, worker, client, DEFAULT_REF, baseline=True)
        worker.osv_output, worker.osv_exit = OSV_VULN, 1
        run = _scan(s, repo, worker, client, "heads/release/1.0", baseline=True)
        assert run.ref == "heads/release/1.0"
    with sf() as s:
        findings = s.query(Finding).all()
        assert len(findings) == 5 and {f.ref for f in findings} == {"heads/release/1.0"}   # varsayilan dalda HICBIR bulgu yok
        snaps = {(c.ref, c.name) for c in s.query(ComponentSnapshot).filter_by(is_current=True).all()}
        assert ("heads/release/1.0", "lodash") in snaps and (DEFAULT_REF, "lodash") not in snaps


def test_fixing_on_release_branch_resolves_only_that_ref(engine, worker):
    sf = sessionmaker(bind=engine, future=True, expire_on_commit=False)
    same = {"main": [("package-lock.json", "vuln")], "release/1.0": [("package-lock.json", "vuln")]}
    client = _github(trees=same, blobs={"vuln": LOCK_VULN, "fixed": LOCK_CLEAN})
    with sf() as s:
        repo = _repo(s)
        _scan(s, repo, worker, client, DEFAULT_REF, baseline=True)
        _scan(s, repo, worker, client, "heads/release/1.0", baseline=True)
        assert s.query(Finding).count() == 10  # ayni CVE, iki ref -> iki AYRI bulgu
        # release dali duzeltildi (temiz lockfile, taze DB, basarili tarama)
        client2 = _github(trees={"release/1.0": [("package-lock.json", "fixed")]}, blobs={"fixed": LOCK_CLEAN})
        worker.osv_output, worker.osv_exit = OSV_CLEAN, 0
        _scan(s, repo, worker, client2, "heads/release/1.0")
    with sf() as s:
        by_ref = {}
        for f in s.query(Finding).all():
            by_ref.setdefault(f.ref, set()).add(f.lifecycle_status)
        assert by_ref == {DEFAULT_REF: {"OPEN"}, "heads/release/1.0": {"RESOLVED"}}
