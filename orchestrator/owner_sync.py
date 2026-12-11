"""Repo katkida bulunanlar (en cok commit atanlar) senkronu -- otomatik sahip atamanin veri kaynagi.

`GET /repos/{owner}/{repo}/contributors` varsayilan daldaki commit sayilarini GitHub kullanici adina gore verir
(e-postasi GitHub hesabina bagli olmayan commit'ler `anon` olarak ayrilir ve burada ALINMAZ). Yalniz kamuya acik
kullanici adi ve sayi saklanir (core/models.py RepoContributor); bot hesaplari (`[bot]`, type=Bot) elenir.
Okuma izni yeter (fine-grained token: Metadata; GitHub App: Metadata read). Panel GitHub'a baglanmaz."""

from __future__ import annotations

import datetime as dt
import logging
import time
from typing import Any, Dict, List, Optional, Tuple

import httpx
from sqlalchemy import delete, or_, select
from sqlalchemy.orm import Session

from core.models import RepoContributor, Repository
from orchestrator.github_auth import API_VERSION_HEADER

LOG = logging.getLogger(__name__)

STALE_AFTER = dt.timedelta(hours=24)  # bir repo bu surede bir yeniden cekilir (commit dagilimi yavas degisir)
BATCH_PER_RUN = 60              # tek turda en fazla repo (rate limit ve tur suresi icin)
PAUSE_SECONDS = 0.2             # istekler arasi kisa bekleme


def parse_contributors(payload: Any) -> List[Tuple[str, int]]:
    """GitHub yanitini [(login, commit sayisi)] yapar: bot / anonim / bozuk kayitlar elenir, sayiya gore azalan."""
    out: Dict[str, int] = {}
    for item in payload if isinstance(payload, list) else []:
        if not isinstance(item, dict):
            continue
        login, count = item.get("login"), item.get("contributions")
        if not isinstance(login, str) or not login or item.get("type") not in (None, "User"):
            continue
        if login.endswith("[bot]") or not isinstance(count, int) or count <= 0:
            continue
        out[login] = out.get(login, 0) + count
    return sorted(out.items(), key=lambda kv: (-kv[1], kv[0].lower()))


def fetch_contributors(api_base_url: str, token: str, full_name: str,
                       client: Optional[httpx.Client] = None, *, repo_id: Optional[int] = None) -> Optional[List[Tuple[str, int]]]:
    """Donen: [(login, sayi)] ya da None (repo bos / liste cok buyuk: GitHub 204 ya da 403 doner -- hata degil, veri yok)."""
    http = client or httpx.Client(timeout=30.0)
    rows = []
    base = api_base_url.rstrip("/")
    endpoint = f"{base}/repos/{full_name}/contributors"
    by_id = f"{base}/repositories/{repo_id}/contributors" if repo_id is not None else None
    try:
        page = 1
        while True:
            # Request successive pages from the configured API only. Never forward credentials to a Link URL.
            response = http.get(
                endpoint, follow_redirects=False,
                params={"per_page": 100, "anon": "false", "page": page},
                headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                         "X-GitHub-Api-Version": API_VERSION_HEADER})
            # Renamed repos redirect to their numeric ID. Retry once on our own
            # configured origin with the stored ID and our original page parameters.
            if (response.status_code == 301 and by_id and endpoint != by_id
                    and response.headers.get("location", "").partition("?")[0] == by_id):
                endpoint = by_id
                continue
            if response.status_code == 204:
                break
            if response.status_code == 403 and "too large" in response.text.lower():
                return None
            response.raise_for_status()
            items = response.json()
            if not isinstance(items, list):
                raise ValueError("invalid contributor list")
            rows.extend(items)
            if not items or "next" not in response.links:
                break
            page += 1
        return parse_contributors(rows)
    finally:
        if client is None:
            http.close()


def due_repos(session: Session, now: dt.datetime, limit: int = BATCH_PER_RUN,
              older_than: Optional[dt.datetime] = None) -> List[Repository]:
    """Taranan (aktif, haric tutulmamis) repolardan verisi `older_than`'dan (varsayilan: 24 saat once) eski olanlar;
    hic cekilmemisler once. Elle yenileme istegi `older_than=istek zamani` verir: istekten sonra cekilmis repo yeniden
    cekilmez, boylece tur dongusu biter."""
    cutoff = older_than or now - STALE_AFTER
    stmt = select(Repository).where(
        Repository.is_active.is_(True), Repository.scan_excluded.is_(False),
        or_(Repository.contributors_synced_at.is_(None), Repository.contributors_synced_at < cutoff))
    return list(session.execute(
        stmt.order_by(Repository.contributors_synced_at.asc().nullsfirst(), Repository.full_name).limit(limit)).scalars())


def store_contributors(session: Session, repo: Repository, rows: List[Tuple[str, int]], now: dt.datetime) -> None:
    session.execute(delete(RepoContributor).where(RepoContributor.repo_id == repo.github_repo_id))
    for login, count in rows:
        session.add(RepoContributor(repo_id=repo.github_repo_id, login=login, contributions=count, fetched_at=now))
    repo.contributors_synced_at = now
    session.flush()


def sync_contributors(session: Session, api_base_url: str, token_for: Any, now: Optional[dt.datetime] = None, *,
                      older_than: Optional[dt.datetime] = None, limit: int = BATCH_PER_RUN,
                      pause: float = PAUSE_SECONDS) -> Dict[str, int]:
    """Bayat repolarin katki verisini ceker. `token_for(session, repo) -> str` repo icin dogru token'i verir
    (GitHub App / baglanti / eski PAT). Bir reponun hatasi digerlerini durdurmaz; basarisiz repo bir sonraki turda
    yeniden denenir (zaman damgasi guncellenmez)."""
    now = now or dt.datetime.now(dt.timezone.utc)
    result = {"checked": 0, "failed": 0}
    with httpx.Client(timeout=30.0) as client:
        for repo in due_repos(session, now, limit, older_than):
            try:
                rows = fetch_contributors(api_base_url, token_for(session, repo), repo.full_name, client,
                                          repo_id=repo.github_repo_id)
                if rows is None:
                    raise RuntimeError("unavailable contributor list")
            except (httpx.HTTPError, RuntimeError, ValueError) as exc:
                result["failed"] += 1
                LOG.warning("Katki verisi alinamadi: repo=%s hata=%s", repo.full_name, type(exc).__name__)
                continue
            store_contributors(session, repo, rows, now)
            result["checked"] += 1
            if pause:
                time.sleep(pause)
    return result
