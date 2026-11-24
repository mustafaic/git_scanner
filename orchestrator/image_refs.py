"""D1 (Hat A tarafi): repodaki Dockerfile*/compose*.yml imaj referanslarini
`repo_image_refs`e esitler. Digest cozumu/tarama: orchestrator/images.py.

Kurallar:
  * Yalniz varsayilan dal (DEFAULT_REF) -- ek ref'lerde imaj referansi toplanmaz.
  * Degismeyen dosya (ayni blob SHA) yeniden indirilmez/ayristirilmaz.
  * Dosya blob'u INDIRILEMEZSE o dosyanin ESKI referanslari KORUNUR (hata bir
    referansi "kayboldu" saymaz -> bulgu yanlislikla kapanmaz).
  * Agac KESILDIYSE (truncated) hicbir referans kapatilmaz.
  * vendor/node_modules/test fixture dizinleri atlanir; repo basina dosya limiti vardir.
"""

from __future__ import annotations

import datetime as dt
from typing import Any, Dict, List, Optional, Tuple

import httpx
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from core.image_refs_parser import MAX_FILE_BYTES, classify_path, parse_image_file
from core.models import DEFAULT_REF, RepoImageRef, Repository
from orchestrator.blind_spots import _VENDOR_DIR_RE
from orchestrator.extraction import SYMLINK_MODE, get_blob_content
from orchestrator.github_auth import GitHubAppAuth

MAX_IMAGE_FILES_PER_REPO = 100


def sync_repo_image_refs_from_github(
    session: Session, api_base_url: str, auth: GitHubAppAuth, repo: Repository, http_client: Optional[httpx.Client] = None,
) -> Dict[str, Any]:
    """Hafif yol ('image_ref_sync' isi): tam extraction YAPMADAN agaci okuyup referanslari esitler
    (ozellik yeni acildiginda push gelmeyen repolarin geri-doldurulmasi icin)."""
    from orchestrator.extraction import get_repo_tree

    tree, truncated = get_repo_tree(api_base_url, auth, repo.owner, repo.name, repo.default_branch, http_client)
    return sync_repo_image_refs(session, api_base_url, auth, repo, tree, truncated, http_client)


def find_image_files(tree_entries: List[Dict[str, Any]]) -> List[Tuple[str, str, str]]:
    """[(path, blob_sha, kind)] -- symlink'ler ve vendor dizinleri haric."""
    out: List[Tuple[str, str, str]] = []
    for e in tree_entries:
        if e.get("type") != "blob" or e.get("mode") == SYMLINK_MODE:
            continue
        path = e.get("path") or ""
        kind = classify_path(path)
        if kind is None or _VENDOR_DIR_RE.search(path):
            continue
        out.append((path, e.get("sha") or "", kind))
    return out


def _current_blob(session: Session, repo_id: int, path: str) -> Optional[str]:
    return session.execute(
        select(RepoImageRef.blob_sha).where(
            RepoImageRef.repo_id == repo_id, RepoImageRef.ref == DEFAULT_REF, RepoImageRef.path == path,
            RepoImageRef.is_current.is_(True),
        ).limit(1)
    ).scalar_one_or_none()


def sync_repo_image_refs(
    session: Session, api_base_url: str, auth: GitHubAppAuth, repo: Repository,
    tree_entries: List[Dict[str, Any]], truncated: bool, http_client: Optional[httpx.Client] = None,
) -> Dict[str, Any]:
    """Ozet (scan_runs.details['images']): files, refs, unresolved, fetch_failed, truncated_files."""
    files = find_image_files(tree_entries)
    over_limit = max(0, len(files) - MAX_IMAGE_FILES_PER_REPO)
    files = files[:MAX_IMAGE_FILES_PER_REPO]
    candidate_paths = {p for p, _, _ in files}
    fetch_failed: List[str] = []
    ref_count = unresolved = 0
    repo_id = repo.github_repo_id

    for path, blob_sha, _kind in files:
        if _current_blob(session, repo_id, path) == blob_sha:
            continue  # degismedi
        content = get_blob_content(api_base_url, auth, repo.owner, repo.name, blob_sha, http_client)
        if content is None or len(content) > MAX_FILE_BYTES:
            fetch_failed.append(path)
            continue
        parsed = parse_image_file(path, content)
        old_rows = session.execute(
            select(RepoImageRef).where(
                RepoImageRef.repo_id == repo_id, RepoImageRef.ref == DEFAULT_REF, RepoImageRef.path == path,
                RepoImageRef.is_current.is_(True),
            )
        ).scalars().all()
        carry = {r.image_name: (r.digest, r.digest_resolved_at) for r in old_rows if r.image_name and r.digest}
        session.execute(
            update(RepoImageRef).where(
                RepoImageRef.repo_id == repo_id, RepoImageRef.ref == DEFAULT_REF, RepoImageRef.path == path,
                RepoImageRef.is_current.is_(True),
            ).values(is_current=False)
        )
        for p in parsed:
            digest, resolved_at = carry.get(p.image_name, (None, None)) if p.image_name else (None, None)
            session.add(RepoImageRef(
                repo_id=repo_id, ref=DEFAULT_REF, path=path, blob_sha=blob_sha, kind=p.kind, line_no=p.line_no,
                stage=p.stage, raw_ref=p.raw_ref[:500], image_name=p.image_name, status=p.status, note=p.note,
                digest=digest, digest_resolved_at=resolved_at,
            ))
            ref_count += 1
            unresolved += p.status == "unresolved"

    if not truncated:
        # Artik agacta olmayan dosyalarin referanslarini kapat (dosya silindi/yeniden adlandirildi).
        existing_paths = session.execute(
            select(RepoImageRef.path).where(
                RepoImageRef.repo_id == repo_id, RepoImageRef.ref == DEFAULT_REF, RepoImageRef.is_current.is_(True)
            ).distinct()
        ).scalars().all()
        gone = [p for p in existing_paths if p not in candidate_paths and not over_limit]
        for path in gone:
            session.execute(
                update(RepoImageRef).where(
                    RepoImageRef.repo_id == repo_id, RepoImageRef.ref == DEFAULT_REF, RepoImageRef.path == path,
                    RepoImageRef.is_current.is_(True),
                ).values(is_current=False)
            )
    if not fetch_failed:
        repo.image_refs_synced_at = dt.datetime.now(dt.timezone.utc)
    total_current = session.execute(
        select(RepoImageRef.status).where(
            RepoImageRef.repo_id == repo_id, RepoImageRef.ref == DEFAULT_REF, RepoImageRef.is_current.is_(True)
        )
    ).scalars().all()
    return {
        "files": len(files), "refs_changed": ref_count, "refs_current": len(total_current),
        "unresolved_current": sum(1 for s in total_current if s == "unresolved"),
        "fetch_failed": fetch_failed[:20], "files_over_limit": over_limit, "truncated": bool(truncated),
    }
