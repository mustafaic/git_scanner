"""V3-2: imaj panelleri ve Coverage icin ortak, SALT-OKUNUR sorgular."""

from __future__ import annotations

import datetime as dt
import re
from typing import Any, Dict, List

from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession

from app.deps import get_repo_names
from core.eol import eol_status
from core.host_collector import CURRENT_COLLECTOR_VERSION
from core.models import Host, HostFinding, HostScan, Image, ImageFinding, ImageInstance, RepoImageRef, SystemHeartbeat

DIGEST_RE = re.compile(r"^sha256:[a-f0-9]{64}$")
OPEN_STATUSES = ("OPEN", "IN_PROGRESS", "REOPENED")
SCAN_STALE_HOURS = 36  # image dongusu 6 saatte bir; bunun cok ustu = tarama durmus


def _age_hours(ts: dt.datetime, now: dt.datetime) -> float:
    return round((now - ts).total_seconds() / 3600, 1)


def referenced_by_digest(db: DbSession, digests: List[str]) -> Dict[str, List[RepoImageRef]]:
    if not digests:
        return {}
    rows = db.execute(
        select(RepoImageRef).where(RepoImageRef.digest.in_(digests), RepoImageRef.is_current.is_(True)).order_by(RepoImageRef.repo_id, RepoImageRef.path)
    ).scalars().all()
    out: Dict[str, List[RepoImageRef]] = {}
    for r in rows:
        out.setdefault(r.digest, []).append(r)
    return out


def open_counts_by_digest(db: DbSession) -> Dict[str, Dict[str, int]]:
    """digest -> {open, patch, no_fix, kev}: 'yama var' = imaji guncel tabanla yeniden insa ederek kapanabilecek bulgu sayisi."""
    rows = db.execute(
        select(
            ImageFinding.image_digest, func.count(), func.count().filter(ImageFinding.fix_status == "PATCH_AVAILABLE"),
            func.count().filter(ImageFinding.fix_status.in_(["NO_FIX_YET", "WONT_FIX", "FIX_UNKNOWN"])),
            func.count().filter(ImageFinding.kev.is_(True)),
        ).where(ImageFinding.lifecycle_status.in_(OPEN_STATUSES)).group_by(ImageFinding.image_digest)
    ).all()
    return {d: {"open": o, "patch": p, "no_fix": n, "kev": k} for d, o, p, n, k in rows}


def image_coverage(db: DbSession) -> Dict[str, Any]:
    """Coverage'a eklenen yeni siniflar: UNRESOLVED_REF, NOT_ASSESSED imajlar, EOL tabanli imajlar, tarama yasi."""
    now = dt.datetime.now(dt.timezone.utc)
    current_refs = db.execute(select(RepoImageRef).where(RepoImageRef.is_current.is_(True))).scalars().all()
    unresolved = [r for r in current_refs if r.status == "unresolved"]
    unreachable = [r for r in current_refs if r.status == "resolved" and r.digest is None and r.resolve_error]
    refd = {r.digest for r in current_refs if r.digest}
    images = db.execute(select(Image).where(Image.digest.in_(refd))).scalars().all() if refd else []
    refs_by_digest = referenced_by_digest(db, list(refd))
    not_assessed = [i for i in images if i.status in ("not_assessed", "failed")]
    eosl = [i for i in images if i.eosl]
    stale = [
        i for i in images
        if i.status == "ready" and (i.last_matched_at is None or i.last_match_status != "success" or _age_hours(i.last_matched_at, now) > SCAN_STALE_HOURS)
    ]
    hb = {h.component: h for h in db.execute(select(SystemHeartbeat).where(SystemHeartbeat.component.in_(["image_scan", "mirror_trivy"]))).scalars()}
    repo_ids = {r.repo_id for r in unresolved + unreachable}
    for lst in refs_by_digest.values():
        repo_ids |= {r.repo_id for r in lst}
    names = get_repo_names(db, list(repo_ids))
    db_detail = (hb["mirror_trivy"].detail or {}) if "mirror_trivy" in hb else {}
    updated_at = db_detail.get("updated_at")
    return {
        "enabled_seen": "image_scan" in hb or "mirror_trivy" in hb,
        "unresolved": unresolved, "unreachable": unreachable, "not_assessed": not_assessed, "eosl": eosl, "stale": stale,
        "refs_by_digest": refs_by_digest, "repo_names": names,
        "scan_age_hours": _age_hours(hb["image_scan"].last_success_at, now) if "image_scan" in hb else None,
        "scan_overdue": "image_scan" in hb and _age_hours(hb["image_scan"].last_success_at, now) > SCAN_STALE_HOURS,
        "trivy_db_age_hours": _age_hours(dt.datetime.fromisoformat(updated_at), now) if updated_at else None,
        "trivy_db_sync_age_hours": _age_hours(hb["mirror_trivy"].last_success_at, now) if "mirror_trivy" in hb else None,
        "image_count": len(images),
    }


def host_coverage(db: DbSession) -> Dict[str, Any]:
    """Coverage'a eklenen sunucu siniflari: EOL host, desteklenmeyen OS, 3. parti (NOT_ASSESSED) paketler,
    toplama hatalari (host anahtari uyusmazligi dahil), tarama yasi, PARTIAL taramalar."""
    now = dt.datetime.now(dt.timezone.utc)
    hosts = db.execute(select(Host).order_by(Host.hostname)).scalars().all()
    latest: Dict[int, HostScan] = {}
    for h in hosts:
        sc = db.execute(
            select(HostScan).where(HostScan.host_id == h.id, HostScan.status != "collect_failed").order_by(HostScan.id.desc()).limit(1)
        ).scalar_one_or_none()
        if sc is not None:
            latest[h.id] = sc
    # Trivy `EOSL` (eslestirme yapildiysa) VEYA surumlu EOL tablosu.
    eol = [h for h in hosts if h.eosl or (h.os_id and eol_status(h.os_id, h.os_version_id)[0] == "eol")]
    unsupported = [h for h in hosts if h.id in latest and latest[h.id].error == "os_unsupported"]
    collect_failed = [h for h in hosts if h.enabled and h.last_collect_status == "failed"]
    key_mismatch = [h for h in collect_failed if h.last_collect_error == "host_key_mismatch"]
    never = [h for h in hosts if h.enabled and h.last_success_scan_at is None]
    stale = [h for h in hosts if h.enabled and h.last_success_scan_at is not None
             and (now - h.last_success_scan_at).total_seconds() > 3 * h.scan_frequency_hours * 3600]
    partial = [h for h in hosts if h.id in latest and latest[h.id].status == "partial"]
    third_party = [(h, latest[h.id]) for h in hosts if h.id in latest and (latest[h.id].third_party_count or 0) > 0]
    eol_unknown = [h for h in hosts if h.os_id and eol_status(h.os_id, h.os_version_id)[0] == "unknown"]
    outdated = [h for h in hosts if h.collector_version is not None and h.collector_version < CURRENT_COLLECTOR_VERSION]
    no_images = [h for h in hosts if h.image_inventory_status in ("no_docker_access", "no_runtime", "partial", "error")]
    origin_rows = db.execute(
        select(ImageInstance.origin, func.count()).where(ImageInstance.running.is_(True), ImageInstance.origin != "registry_verified")
        .group_by(ImageInstance.origin).order_by(ImageInstance.origin)
    ).all()
    return {
        "hosts": hosts, "latest": latest, "eol": eol, "unsupported": unsupported, "collect_failed": collect_failed,
        "key_mismatch": key_mismatch, "never": never, "stale": stale, "partial": partial, "third_party": third_party,
        "eol_unknown": eol_unknown, "outdated": outdated, "no_images": no_images, "unverified_origins": origin_rows,
        "executor_age_hours": _executor_age(db, now),
    }


def _executor_age(db: DbSession, now: dt.datetime):
    hb = db.get(SystemHeartbeat, "executor")
    return _age_hours(hb.last_success_at, now) if hb else None

