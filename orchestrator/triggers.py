"""Degisiklik algilama ve tetikleme (master_prompt.md 3.5): hizli yoklama
(GraphQL batch HEAD SHA), elle tetikleme, debounce, oncelikli kuyruk.

Tetikleyici YALNIZCA "bu repoyu simdi kontrol et" der; gercek durum HER
ZAMAN GitHub API'den okunur (bkz. orchestrator/sync.py), tetikleyicinin
tasidigi veriye GUVENILMEZ (sahte tetikleyici en kotu ihtimalle zararsiz
bir fazladan kontrol uretir).
"""

from __future__ import annotations

import datetime as dt
import json
import logging
from typing import Dict, List, Optional

import httpx
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from core.models import Repository, ScanTrigger
from orchestrator.github_auth import GitHubAppAuth
from orchestrator.jobs import build_idempotency_key, enqueue_job

LOG = logging.getLogger(__name__)


def _graphql_endpoint(api_base_url: str) -> str:
    """VERIFIED_FACTS.md: github.com -> api.github.com/graphql;
    GHES -> https://<host>/api/graphql (REST taban yolu /api/v3'u degistirir)."""
    base = api_base_url.rstrip("/")
    if base == "https://api.github.com":
        return "https://api.github.com/graphql"
    if base.endswith("/api/v3"):
        return base[: -len("/api/v3")] + "/api/graphql"
    return base + "/graphql"


POLL_BATCH_SIZE = 50  # tek GraphQL isteginde en fazla bu kadar repo (cok buyuk sorgu kaynak sinirina takilmasin)


def poll_head_shas(
    api_base_url: str, auth: GitHubAppAuth, repos: List[Repository], http_client: Optional[httpx.Client] = None
) -> Dict[int, str]:
    """GraphQL batch sorgu: cok sayida reponun HEAD SHA'sini az istekte
    alir (master_prompt.md 3.5.1 "tek sorguda cok repo"; POLL_BATCH_SIZE'lik parcalar). Donen:
    {github_repo_id: head_sha} (sadece basariyla okunabilenler)."""
    if not repos:
        return {}
    client = http_client or httpx.Client(timeout=30.0)
    result: Dict[int, str] = {}
    for start in range(0, len(repos), POLL_BATCH_SIZE):
        result.update(_poll_head_sha_batch(api_base_url, auth, repos[start:start + POLL_BATCH_SIZE], client))
    return result


def _poll_head_sha_batch(
    api_base_url: str, auth: GitHubAppAuth, repos: List[Repository], client: httpx.Client
) -> Dict[int, str]:
    aliases = [f"r{i}" for i in range(len(repos))]
    parts = [
        f'{alias}: repository(owner: {json.dumps(repo.owner)}, name: {json.dumps(repo.name)}) '
        f'{{ defaultBranchRef {{ target {{ oid }} }} }}'
        for alias, repo in zip(aliases, repos)
    ]
    query = "query { " + " ".join(parts) + " }"

    response = client.post(
        _graphql_endpoint(api_base_url),
        json={"query": query},
        headers={"Authorization": f"Bearer {auth.get_token()}", "Accept": "application/vnd.github+json"},
    )
    if response.status_code != 200:
        raise RuntimeError(f"GraphQL batch HEAD sorgusu basarisiz: HTTP {response.status_code}")
    data = response.json().get("data") or {}

    result: Dict[int, str] = {}
    for alias, repo in zip(aliases, repos):
        node = data.get(alias)
        if node and node.get("defaultBranchRef"):
            result[repo.github_repo_id] = node["defaultBranchRef"]["target"]["oid"]
    return result


def record_trigger(session: Session, repo_id: int, source: str, note: Optional[str] = None) -> None:
    """source: 'poll' | 'manual' | 'webhook' | 'reconcile'."""
    session.add(ScanTrigger(repo_id=repo_id, source=source, note=note))


def consume_triggers_and_enqueue(
    session: Session, debounce_window_seconds: int, now: Optional[dt.datetime] = None
) -> int:
    """Bekleyen (consumed_at IS NULL) tetikleyicileri repo bazinda gruplayip
    HER REPO icin EN FAZLA BIR 'repo_check' isi kuyruga ekler (debounce,
    master_prompt.md 3.5 "Debounce ve birlesme"). idempotency_key, isin
    DEBOUNCE PENCERESI bazinda tekilligini saglar -- ayni pencerede tekrar
    cagrilirsa ON CONFLICT DO NOTHING ile sessizce atlanir.

    Donen: kuyruga eklenen is sayisi.
    """
    now = now or dt.datetime.now(dt.timezone.utc)
    bucket = int(now.timestamp() // debounce_window_seconds)

    pending_rows = session.execute(
        select(ScanTrigger.repo_id, ScanTrigger.source).where(ScanTrigger.consumed_at.is_(None))
    ).all()
    # Elle "Simdi tara" (source='manual') yeni commit olmasa da taramayi zorlar (2026-12-11: buton "calismiyor
    # gibi" gorunuyordu -- commit degismediyse hicbir sey olmuyordu). Ayri anahtar: ayni pencerede kuyruga
    # girmis bir yoklama isi elle istegi yutmasin.
    forced = {repo_id for repo_id, source in pending_rows if source == "manual"}
    pending = sorted({repo_id for repo_id, _source in pending_rows})

    enqueued = 0
    for repo_id in pending:
        force = repo_id in forced
        key = build_idempotency_key("repo_check", repo_id, f"{bucket}:manual" if force else str(bucket))
        job_id = enqueue_job(session, "repo_check", key, repo_id=repo_id, priority=10,
                             payload={"force": True} if force else None)
        if job_id is not None:
            enqueued += 1
        session.execute(
            update(ScanTrigger).where(ScanTrigger.repo_id == repo_id, ScanTrigger.consumed_at.is_(None)).values(consumed_at=now)
        )
    return enqueued
