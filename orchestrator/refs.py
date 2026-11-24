"""R2: ek branch/tag taramasi (varsayilan dal disinda).

Hangi ref'lerin izlenecegi CONFIG ile belirlenir (core/config.py):
  EXTRA_REFS_BRANCH_PATTERNS  -- virgulle ayrilmis fnmatch kaliplari (ör. "release/*,production")
  EXTRA_REFS_LAST_TAGS        -- en yeni N tag (0 = kapali)
  EXTRA_REFS_MAX_PER_REPO     -- repo basina ust sinir (rate-limit/sure korumasi)
Her sey kapaliysa (varsayilan) bu modul HIC GitHub cagrisi yapmaz.

Ref adlari `heads/<dal>` ve `tags/<etiket>` bicimindedir (GitHub REST'in
`commits/{ref}` bicimiyle ayni; bkz. orchestrator/sync.py). Varsayilan dal
burada ele ALINMAZ (core.models.DEFAULT_REF, mevcut yol).

Tag SIRALAMASI: GitHub'in `/tags` yaniti isim sirasina yakin (gozlem: yeni->eski
gorunuyor ama sozlesme belgelenmemis, ASSUMPTIONS #20). Bu yuzden "en yeni N"
sayisal surum anahtariyla kendimiz siralariz; surum olmayan tag'ler API sirasiyla
sona eklenir.
"""

from __future__ import annotations

import datetime as dt
import fnmatch
import logging
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from core.models import RepoRef, Repository
from orchestrator.github_auth import API_VERSION_HEADER, GitHubAppAuth

LOG = logging.getLogger(__name__)

MAX_PAGES = 5  # 5 x 100 dal/tag; daha fazlasi icin config'i daralt
_NUM_RE = re.compile(r"\d+")


@dataclass(frozen=True)
class RefInfo:
    ref: str   # 'heads/release/1.2' | 'tags/v1.0.0'
    kind: str  # 'branch' | 'tag'
    sha: str


def parse_patterns(raw: str) -> List[str]:
    return [p.strip() for p in (raw or "").split(",") if p.strip()]


def _version_key(tag: str) -> Optional[Tuple[int, ...]]:
    nums = _NUM_RE.findall(tag)
    return tuple(int(n) for n in nums[:6]) if nums else None


def select_refs(
    branches: List[Dict[str, Any]], tags: List[Dict[str, Any]], default_branch: str,
    branch_patterns: List[str], last_tags: int, max_refs: int,
) -> List[RefInfo]:
    """Saf fonksiyon: API listelerinden izlenecek ref'leri secer (varsayilan dal haric)."""
    selected: List[RefInfo] = []
    for b in branches:
        name = b.get("name") or ""
        sha = (b.get("commit") or {}).get("sha")
        if not name or not sha or name == default_branch:
            continue
        if any(fnmatch.fnmatchcase(name, pat) for pat in branch_patterns):
            selected.append(RefInfo(f"heads/{name}", "branch", sha))
    if last_tags > 0:
        versioned, other = [], []
        for t in tags:
            name, sha = t.get("name") or "", (t.get("commit") or {}).get("sha")
            if not name or not sha:
                continue
            key = _version_key(name)
            (versioned if key else other).append((key, RefInfo(f"tags/{name}", "tag", sha)))
        versioned.sort(key=lambda kv: kv[0], reverse=True)
        selected.extend(info for _, info in (versioned + other)[:last_tags])
    return selected[:max_refs]


def _paged_get(client: httpx.Client, url: str, headers: Dict[str, str]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for page in range(1, MAX_PAGES + 1):
        response = client.get(url, params={"per_page": 100, "page": page}, headers=headers)
        if response.status_code != 200:
            raise RuntimeError(f"ref listesi alinamadi: HTTP {response.status_code}")
        items = response.json()
        out.extend(items)
        if len(items) < 100:
            break
    return out


def list_candidate_refs(
    api_base_url: str, auth: GitHubAppAuth, repo: Repository, branch_patterns: List[str], last_tags: int,
    max_refs: int, http_client: Optional[httpx.Client] = None,
) -> List[RefInfo]:
    """GitHub'dan dal/tag listesini alir (yalniz ihtiyac varsa). Tum cagrilar
    salt-okunur (Contents/Metadata read izni yeterli)."""
    if not branch_patterns and last_tags <= 0:
        return []
    client = http_client or httpx.Client(timeout=30.0)
    headers = {"Authorization": f"Bearer {auth.get_token()}", "Accept": "application/vnd.github+json",
               "X-GitHub-Api-Version": API_VERSION_HEADER}
    base = f"{api_base_url.rstrip('/')}/repos/{repo.owner}/{repo.name}"
    branches = _paged_get(client, f"{base}/branches", headers) if branch_patterns else []
    tags = _paged_get(client, f"{base}/tags", headers) if last_tags > 0 else []
    return select_refs(branches, tags, repo.default_branch, branch_patterns, last_tags, max_refs)


def sync_repo_refs(session: Session, repo_id: int, candidates: List[RefInfo]) -> List[RefInfo]:
    """repo_refs'i adaylarla esitler. Donen: TARANMASI GEREKEN ref'ler (yeni ya da
    SHA'si degisen). Artik eslesmeyen ref'ler `active=False` olur (bulgulari
    SILINMEZ; ref bir daha taranmaz ve panelde 'izlenmiyor' gorunur)."""
    existing = {r.ref: r for r in session.execute(select(RepoRef).where(RepoRef.repo_id == repo_id)).scalars().all()}
    now = dt.datetime.now(dt.timezone.utc)
    to_scan: List[RefInfo] = []
    seen = set()
    for c in candidates:
        seen.add(c.ref)
        row = existing.get(c.ref)
        if row is None:
            session.add(RepoRef(repo_id=repo_id, ref=c.ref, kind=c.kind, last_seen_sha=None, active=True))
            to_scan.append(c)
        else:
            if not row.active:
                row.active = True
            if row.last_seen_sha != c.sha:
                to_scan.append(c)
    for ref, row in existing.items():
        if ref not in seen and row.active:
            row.active = False
            row.updated_at = now
    session.flush()
    return to_scan


def mark_ref_scanned(session: Session, repo_id: int, ref: str, sha: str) -> None:
    row = session.execute(select(RepoRef).where(RepoRef.repo_id == repo_id, RepoRef.ref == ref)).scalar_one()
    row.last_seen_sha = sha
