"""R4 (Hat A tarafi): lockfile'i OLMAYAN manifest'lerin surum kisitlarini
`manifest_dependencies`e yazar. Esleme: orchestrator/manifest_match.py.

Aday kurallari (gurultuyu sinirlar):
  * package.json -- ayni dizinde VEYA ust dizinlerden birinde npm lockfile'i
    (package-lock.json/yarn.lock/pnpm-lock.yaml/npm-shrinkwrap.json) YOKSA
    (monorepo kok lockfile'i alt paketleri kapsar). vendor/node_modules haric.
  * requirements.txt -- yalniz `==` ile SABITLENMEMIS satirlar (sabitlenmisler
    Hat A'da Trivy envanteri ile ele alinir).
Boyut/adet sinirlari core.manifest_parser'da.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

import httpx
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from core.manifest_parser import MAX_MANIFEST_BYTES, ManifestDep, parse_package_json, parse_requirements_unpinned
from core.models import ManifestDependency, Repository
from orchestrator.blind_spots import _VENDOR_DIR_RE
from orchestrator.extraction import get_blob_content
from orchestrator.github_auth import GitHubAppAuth

MAX_PACKAGE_JSON_PER_REPO = 50
NPM_LOCKFILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json", "bun.lockb", "bun.lock"}


def _dirname(path: str) -> str:
    return path.rsplit("/", 1)[0] if "/" in path else ""


def _ancestors(directory: str) -> List[str]:
    out = [directory]
    while directory:
        directory = _dirname(directory)
        out.append(directory)
    return out


def find_manifest_candidates(tree_entries: List[Dict[str, Any]], lockfile_paths: List[str]) -> List[Tuple[str, str, str]]:
    """Donen: [(path, blob_sha, tur)] -- tur: 'package.json' | 'requirements.txt'."""
    blobs = [e for e in tree_entries if e.get("type") == "blob"]
    lock_dirs = {_dirname(e["path"]) for e in blobs if e["path"].rsplit("/", 1)[-1] in NPM_LOCKFILES}
    out: List[Tuple[str, str, str]] = []
    pkg_count = 0
    for e in blobs:
        path, sha = e.get("path") or "", e.get("sha") or ""
        base = path.rsplit("/", 1)[-1]
        if _VENDOR_DIR_RE.search(path):
            continue
        if base == "package.json" and not (set(_ancestors(_dirname(path))) & lock_dirs):
            pkg_count += 1
            if pkg_count <= MAX_PACKAGE_JSON_PER_REPO:
                out.append((path, sha, "package.json"))
        elif base == "requirements.txt" and path in set(lockfile_paths):
            out.append((path, sha, "requirements.txt"))
    return out


def _current_blob_sha(session: Session, repo_id: int, ref: str, path: str) -> Optional[str]:
    return session.execute(
        select(ManifestDependency.manifest_blob_sha).where(
            ManifestDependency.repo_id == repo_id, ManifestDependency.ref == ref,
            ManifestDependency.manifest_path == path, ManifestDependency.is_current.is_(True),
        ).limit(1)
    ).scalar_one_or_none()


def sync_manifest_dependencies(
    session: Session, api_base_url: str, auth: GitHubAppAuth, repo: Repository, ref: str, scan_run_id: int,
    tree_entries: List[Dict[str, Any]], lockfile_paths: List[str], changed_contents: Dict[str, Tuple[str, bytes]],
    truncated: bool, http_client: Optional[httpx.Client] = None,
) -> Dict[str, Any]:
    """Manifest kisitlarini `manifest_dependencies`e esitler. Donen ozet
    ({'manifests','dependencies','skipped_specs'}) scan_runs.details'e yazilir."""
    candidates = find_manifest_candidates(tree_entries, lockfile_paths)
    candidate_paths = {p for p, _, _ in candidates}
    skipped_specs: List[str] = []
    total_deps = 0
    for path, blob_sha, kind in candidates:
        if kind == "requirements.txt":
            # yalniz DEGISEN requirements.txt yeniden okunur (icerik zaten indirilmisti)
            if path not in changed_contents:
                continue
            content = changed_contents[path][1]
            deps: List[ManifestDep] = parse_requirements_unpinned(content)
        else:
            if _current_blob_sha(session, repo.github_repo_id, ref, path) == blob_sha:
                continue
            content = get_blob_content(api_base_url, auth, repo.owner, repo.name, blob_sha, http_client)
            if content is None or len(content) > MAX_MANIFEST_BYTES:
                skipped_specs.append(f"{path}: indirilemedi/cok buyuk")
                continue
            deps, skipped = parse_package_json(content)
            skipped_specs.extend(f"{path}: {s}" for s in skipped)
        session.execute(
            update(ManifestDependency).where(
                ManifestDependency.repo_id == repo.github_repo_id, ManifestDependency.ref == ref,
                ManifestDependency.manifest_path == path, ManifestDependency.is_current.is_(True),
            ).values(is_current=False)
        )
        for d in deps:
            session.add(ManifestDependency(
                repo_id=repo.github_repo_id, ref=ref, manifest_path=path, manifest_blob_sha=blob_sha,
                scan_run_id=scan_run_id, ecosystem=d.ecosystem, name=d.name, version_constraint=d.constraint[:200], scope=d.scope,
            ))
        total_deps += len(deps)

    if not truncated:
        # Artik aday olmayan manifest'ler (lockfile eklendi / dosya silindi): kapat.
        stale = session.execute(
            select(ManifestDependency.manifest_path).where(
                ManifestDependency.repo_id == repo.github_repo_id, ManifestDependency.ref == ref,
                ManifestDependency.is_current.is_(True),
            ).distinct()
        ).scalars().all()
        for path in stale:
            if path not in candidate_paths:
                session.execute(
                    update(ManifestDependency).where(
                        ManifestDependency.repo_id == repo.github_repo_id, ManifestDependency.ref == ref,
                        ManifestDependency.manifest_path == path, ManifestDependency.is_current.is_(True),
                    ).values(is_current=False)
                )
    return {"manifests": len(candidates), "dependencies": total_deps, "skipped_specs": skipped_specs[:50]}
