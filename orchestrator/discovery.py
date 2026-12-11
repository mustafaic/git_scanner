"""Repo discovery: GitHub App installation'inin gorebildigi repolari
listeler ve `repositories` tablosuna upsert eder.

VERIFIED_FACTS.md: GET /installation/repositories installation access
token ile cagrilir (JWT ile DEGIL), yanit {total_count, repositories[],
repository_selection}, per_page max 100.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, Iterable, List, Optional, Set

import httpx
from sqlalchemy import case
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from core.models import Repository
from orchestrator.github_auth import API_VERSION_HEADER, GitHubAppAuth

LOG = logging.getLogger(__name__)


def list_installation_repositories(
    api_base_url: str,
    auth: GitHubAppAuth,
    http_client: Optional[httpx.Client] = None,
) -> List[Dict[str, Any]]:
    client = http_client or httpx.Client(timeout=30.0)
    repos: List[Dict[str, Any]] = []
    page = 1
    while True:
        response = client.get(
            f"{api_base_url.rstrip('/')}/installation/repositories",
            params={"per_page": 100, "page": page},
            headers={
                "Authorization": f"Bearer {auth.get_token()}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": API_VERSION_HEADER,
            },
        )
        if response.status_code != 200:
            raise RuntimeError(f"Installation repo listesi alinamadi: HTTP {response.status_code}")
        data = response.json()
        page_repos = data.get("repositories", [])
        repos.extend(page_repos)
        if len(page_repos) < 100:
            break
        page += 1
    return repos


def fetch_repository_by_name(
    api_base_url: str,
    token: str,
    owner: str,
    repo_name: str,
    http_client: Optional[httpx.Client] = None,
) -> Dict[str, Any]:
    """Tek bir repo icin GitHub REST API'den meta bilgi ceker -- GitHub App
    installation token'indan BAGIMSIZ, admin'in panelden girdigi kendi PAT'i
    ile (Faz 1, hibrit model: panelden GitHub token ile repo ekleme).
    HTTP hatasini oldugu gibi yukari firlatir (`raise_for_status`); caller
    (orchestrator/main.py `_process_onboarding_requests`) durum koduna gore
    gelistirici-dostu bir hata metnine cevirir."""
    client = http_client or httpx.Client(timeout=30.0)
    response = client.get(
        f"{api_base_url.rstrip('/')}/repos/{owner}/{repo_name}",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": API_VERSION_HEADER,
        },
    )
    response.raise_for_status()
    return response.json()


def upsert_single_repository(session: Session, repo_json: Dict[str, Any], discovered_via: str) -> int:
    """`upsert_repositories`'in (App'in toplu kesfi) TERSINE, DIGER repolarin
    is_active durumuna DOKUNMAZ -- sadece bu tek repoyu ekler/gunceller
    (panelden PAT ile manuel onboarding icin). Donen: github_repo_id."""
    github_repo_id = repo_json["id"]
    fields = _repo_fields(repo_json)
    fields["discovered_via"] = discovered_via
    stmt = (
        pg_insert(Repository)
        .values(github_repo_id=github_repo_id, **fields)
        .on_conflict_do_update(index_elements=[Repository.github_repo_id], set_=fields)
    )
    session.execute(stmt)
    return github_repo_id


def _repo_fields(repo: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "full_name": repo["full_name"],
        "owner": repo["owner"]["login"],
        "name": repo["name"],
        "default_branch": repo.get("default_branch") or "main",
        "visibility": repo.get("visibility") or ("private" if repo.get("private") else "public"),
        "archived": bool(repo.get("archived")),
        "fork": bool(repo.get("fork")),
        "is_active": True,
    }


def upsert_repositories(session: Session, repos_json: Iterable[Dict[str, Any]]) -> int:
    """Gelen repo JSON'larini `repositories`'e upsert eder; installation'dan
    kaybolan (silinen/erisimi kaldirilan) repolari SESSIZCE SILMEZ, sadece
    is_active=False isaretler (master_prompt.md 3.2.9).

    Donen deger: islenen (upsert edilen) repo sayisi.
    """
    count = 0
    seen_ids: Set[int] = set()
    # App kurulumu bir GitHub baglantisinin reposunu da goruyorsa repo App'e gecer (App tercih edilen kaynak;
    # orchestrator/connections.py App repolarina dokunmaz). PG'de SET ifadeleri ESKI satiri gorur.
    from_connection = Repository.discovered_via == "connection"
    takeover = {
        "discovered_via": case((from_connection, "github_app"), else_=Repository.discovered_via),
        "connection_id": case((from_connection, None), else_=Repository.connection_id),
    }
    for repo in repos_json:
        github_repo_id = repo["id"]
        seen_ids.add(github_repo_id)
        fields = _repo_fields(repo)
        stmt = (
            pg_insert(Repository)
            .values(github_repo_id=github_repo_id, **fields)
            .on_conflict_do_update(index_elements=[Repository.github_repo_id], set_={**fields, **takeover})
        )
        session.execute(stmt)
        count += 1

    # Yalniz App'in kendi repolari pasife alinir: panelden token/baglantiyla eklenen repolar App kurulumunda
    # gorunmez ve App'in listesinde olmamalari normaldir (2026-12-11 duzeltmesi: hepsi pasif oluyordu).
    app_only = Repository.discovered_via == "github_app"
    if seen_ids:
        session.execute(
            Repository.__table__.update()
            .where(app_only, Repository.github_repo_id.not_in(seen_ids))
            .values(is_active=False)
        )
    else:
        session.execute(Repository.__table__.update().where(app_only).values(is_active=False))
    return count
