"""V3-2: imaj panelleri ve Coverage icin ortak, SALT-OKUNUR sorgular."""

from __future__ import annotations

import datetime as dt
import re
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession

from app.deps import get_repo_names
from core.eol import eol_status
from core.host_collector import CURRENT_COLLECTOR_VERSION
from core.image_usage import digests_in_use, repo_digest_expr
from core.rhel_gate import rhel_blocked, rhel_unverified
from core.models import Host, HostFinding, HostScan, Image, ImageFinding, ImageInstance, RepoImageRef, SystemHeartbeat

DIGEST_RE = re.compile(r"^sha256:[a-f0-9]{64}$")
OPEN_STATUSES = ("OPEN", "IN_PROGRESS", "REOPENED")
SCAN_STALE_HOURS = 36  # image dongusu 6 saatte bir; bunun cok ustu = tarama durmus


def _age_hours(ts: dt.datetime, now: dt.datetime) -> float:
    return round((now - ts).total_seconds() / 3600, 1)


def referenced_by_digest(db: DbSession, digests: List[str]) -> Dict[str, List[RepoImageRef]]:
    """digest -> guncel repo referanslari (kaynak: repo / YAKLASIK)."""
    if not digests:
        return {}
    expr = repo_digest_expr()
    rows = db.execute(
        select(RepoImageRef, expr).where(expr.in_(digests), RepoImageRef.is_current.is_(True))
        .order_by(RepoImageRef.repo_id, RepoImageRef.path)
    ).all()
    out: Dict[str, List[RepoImageRef]] = {}
    for ref, digest in rows:
        out.setdefault(digest, []).append(ref)
    return out


def running_by_digest(db: DbSession, digests: List[str]) -> Dict[str, List[Tuple[ImageInstance, Host]]]:
    """digest -> o imaji CALISTIRAN (sunucu, container) listesi (kaynak: sunucuda calisan / KESIN)."""
    if not digests:
        return {}
    rows = db.execute(
        select(ImageInstance, Host).join(Host, Host.id == ImageInstance.host_id)
        .where(ImageInstance.platform_digest.in_(digests), ImageInstance.running.is_(True))
        .order_by(Host.hostname, ImageInstance.container_name)
    ).all()
    out: Dict[str, List[Tuple[ImageInstance, Host]]] = {}
    for inst, host in rows:
        out.setdefault(inst.platform_digest, []).append((inst, host))
    return out


def host_counts(running: Dict[str, List[Tuple[ImageInstance, Host]]]) -> Dict[str, Dict[str, int]]:
    return {d: {"containers": len(rows), "hosts": len({h.id for _, h in rows})} for d, rows in running.items()}


_ORIGIN_REASONS = {
    "local_build": "LOCAL_BUILD", "registry_not_allowed": "REGISTRY_NOT_ALLOWED", "registry_not_found": "REGISTRY_NOT_FOUND",
    "registry_unverified": "REGISTRY_UNVERIFIED", "pending": "PENDING_VERIFICATION", "unknown": "NO_IMAGE_INFO",
}


def assessment_reason(inst: ImageInstance, image: Optional[Image], host_scan_enabled: bool) -> Optional[str]:
    """None = calisan imaj degerlendirildi; aksi halde NOT_ASSESSED neden kodu ('taranamayan != temiz')."""
    if inst.platform_digest is None:
        return _ORIGIN_REASONS.get(inst.origin, "PENDING_VERIFICATION")
    if image is not None and image.sbom_gz is not None and image.last_matched_at is not None:
        return None
    if image is not None and image.status == "not_assessed":
        return (image.not_assessed_reason or "NOT_ASSESSED").upper()
    if image is not None and image.status == "failed":
        return "SCAN_FAILED"
    if not host_scan_enabled and (image is None or image.sbom_gz is None):
        return "HOST_IMAGE_SCAN_DISABLED"
    return "PENDING_SCAN"


def container_assessments(
    db: DbSession, host_scan_enabled: bool, host_id: Optional[int] = None,
) -> List[Dict[str, Any]]:
    """Calisan her container: {inst, host, image, reason}."""
    query = (
        select(ImageInstance, Host).join(Host, Host.id == ImageInstance.host_id)
        .where(ImageInstance.running.is_(True)).order_by(Host.hostname, ImageInstance.container_name)
    )
    if host_id is not None:
        query = query.where(ImageInstance.host_id == host_id)
    rows = db.execute(query).all()
    digests = list({i.platform_digest for i, _ in rows if i.platform_digest})
    images = {
        i.digest: i for i in db.execute(select(Image).where(Image.digest.in_(digests))).scalars()
    } if digests else {}
    out = []
    for inst, host in rows:
        image = images.get(inst.platform_digest)
        out.append({"inst": inst, "host": host, "image": image,
                    "reason": assessment_reason(inst, image, host_scan_enabled)})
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


def image_coverage(db: DbSession, host_scan_enabled: bool = False) -> Dict[str, Any]:
    """Coverage'a eklenen yeni siniflar: UNRESOLVED_REF, NOT_ASSESSED imajlar, EOL tabanli imajlar, tarama yasi."""
    now = dt.datetime.now(dt.timezone.utc)
    current_refs = db.execute(select(RepoImageRef).where(RepoImageRef.is_current.is_(True))).scalars().all()
    unresolved = [r for r in current_refs if r.status == "unresolved"]
    unreachable = [r for r in current_refs if r.status == "resolved" and r.digest is None and r.resolve_error]
    refd = digests_in_use(db)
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
    containers = container_assessments(db, host_scan_enabled)
    return {
        "partial": [i for i in images if i.last_match_status in ("partial", "failed")],
        "containers_total": len(containers),
        "containers_not_assessed": [c for c in containers if c["reason"]],
        "running_by_digest": running_by_digest(db, list(refd)),
        "enabled_seen": "image_scan" in hb or "mirror_trivy" in hb,
        "unresolved": unresolved, "unreachable": unreachable, "not_assessed": not_assessed, "eosl": eosl, "stale": stale,
        "refs_by_digest": refs_by_digest, "repo_names": names,
        "scan_age_hours": _age_hours(hb["image_scan"].last_success_at, now) if "image_scan" in hb else None,
        "scan_overdue": "image_scan" in hb and _age_hours(hb["image_scan"].last_success_at, now) > SCAN_STALE_HOURS,
        "trivy_db_age_hours": _age_hours(dt.datetime.fromisoformat(updated_at), now) if updated_at else None,
        "trivy_db_sync_age_hours": _age_hours(hb["mirror_trivy"].last_success_at, now) if "mirror_trivy" in hb else None,
        "grype_db_age_hours": _mirror_age(db, "mirror_grype", now),
        "image_count": len(images),
    }


def infra_summary(db: DbSession) -> Optional[Dict[str, int]]:
    """"Bugun" sayfasindaki altyapi karti; hic sunucu/imaj yoksa None (kart gosterilmez)."""
    hosts = db.execute(select(func.count()).select_from(Host)).scalar_one()
    images = db.execute(select(func.count()).select_from(Image)).scalar_one()
    if not hosts and not images:
        return None
    out = {"hosts": hosts, "images": images, "image_open": 0, "host_open": 0, "kev": 0, "critical": 0}
    for key, model in (("image_open", ImageFinding), ("host_open", HostFinding)):
        total, kev, critical = db.execute(
            select(func.count(), func.count().filter(model.kev.is_(True)),
                   func.count().filter(model.severity_cvss_score >= 9.0))
            .where(model.lifecycle_status.in_(OPEN_STATUSES))
        ).one()
        out[key] = total
        out["kev"] += kev
        out["critical"] += critical
    out["collect_failed"] = db.execute(
        select(func.count()).select_from(Host).where(Host.enabled.is_(True), Host.last_collect_status == "failed")
    ).scalar_one()
    out["not_assessed_containers"] = db.execute(
        select(func.count()).select_from(ImageInstance)
        .where(ImageInstance.running.is_(True), ImageInstance.platform_digest.is_(None))
    ).scalar_one()
    return out


def host_coverage(db: DbSession, rhel_validated: bool = False) -> Dict[str, Any]:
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
    rhel_gated = [h for h in hosts if rhel_blocked(h.os_id, h.environment, rhel_validated)]
    rhel_open = [h for h in hosts if rhel_unverified(h.os_id, rhel_validated) and h not in rhel_gated]
    runtime_unassessed = [
        (h, (latest[h.id].details or {}).get("runtime_unassessed")) for h in hosts
        if h.id in latest and (latest[h.id].details or {}).get("runtime_unassessed")
    ]
    return {
        "rhel_blocked": rhel_gated, "rhel_unverified": rhel_open, "runtime_unassessed": runtime_unassessed,
        "grype_db_age_hours": _mirror_age(db, "mirror_grype", now),
        "hosts": hosts, "latest": latest, "eol": eol, "unsupported": unsupported, "collect_failed": collect_failed,
        "key_mismatch": key_mismatch, "never": never, "stale": stale, "partial": partial, "third_party": third_party,
        "eol_unknown": eol_unknown, "outdated": outdated, "no_images": no_images, "unverified_origins": origin_rows,
        "executor_age_hours": _executor_age(db, now),
    }


def _mirror_age(db: DbSession, component: str, now: dt.datetime) -> Optional[float]:
    """Mirror heartbeat'indeki DB YAYIN yasi (saat); kayit yoksa None."""
    hb = db.get(SystemHeartbeat, component)
    updated = (hb.detail or {}).get("updated_at") if hb else None
    return _age_hours(dt.datetime.fromisoformat(updated), now) if updated else None


def _executor_age(db: DbSession, now: dt.datetime):
    hb = db.get(SystemHeartbeat, "executor")
    return _age_hours(hb.last_success_at, now) if hb else None

