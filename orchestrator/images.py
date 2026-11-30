"""Imaj CVE boru hatti (V3-2, D3-D5): digest cozumu -> cekim -> envanter -> eslestirme -> lifecycle.

Akis (her adim AYRI, kisa transaction'lar halinde `run_image_cycle` icinde):
  1. resolve_refs   : repo referanslarindaki etiket -> digest (orchestrator, crane, allowlist'li)
  2. acquire_images : yeni digest'ler icin manifest limit kontrolu + OCI layout cekimi +
                      worker'da Trivy envanteri (imaj icerigi ENVANTERDEN SONRA SILINIR)
  3. match_images   : saklanan envanter + offline Trivy DB (imaji YENIDEN CEKMEDEN) -> bulgular
  4. reconcile      : kullanilmayan digest'lerin bulgulari (yalniz referans toplama basariliysa) RESOLVED
  5. enrich + purge : KEV/EPSS; kullanilmayan imajlarin envanter blob'unu temizle

RESOLVED guvenligi: bulgu yalnizca (envanter okundu + eslestirme basarili + DB taze +
sanity gate gecti) ise `not_present_in_latest_successful_scan` ile kapanir; aksi halde
tarama 'partial'/'failed' sayilir ve HICBIR bulgu kapanmaz.
"""

from __future__ import annotations

import datetime as dt
import gzip
import hashlib
import logging
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import func, select, true
from sqlalchemy.orm import Session

from adapters.trivy_image import (
    ParsedImageReport, count_sbom_components, parse_vulnerability_report, sanitize_cyclonedx,
)
from core.image_model import (
    enrich_image_findings, ingest_image_findings, reopen_referenced, resolve_unreferenced,
)
from core.db import session_scope
from core.models import Image, RepoImageRef, Repository, ScanRun
from core.worker_protocol import WorkerJob
from orchestrator import registry as registry_mod
from orchestrator.registry import (
    DEFINITIVE_ERRORS, ERR_INSUFFICIENT_DISK, RegistryError, dir_size_bytes, parse_allowlist,
)
from orchestrator.trivy_db import DbInfo, current_db, db_is_fresh
from orchestrator.worker_runner import run_worker_job

LOG = logging.getLogger(__name__)

MAX_PULL_ATTEMPTS = 5
FAILED_RETRY_HOURS = 6
DEFINITIVE_RETRY_HOURS = 24
ERR_SBOM_FAILED = "sbom_failed"
ERR_PULL_FAILED = "pull_failed"


@dataclass
class ImageCfg:
    """Settings'ten gerekli alanlar (testte dogrudan olusturulur)."""
    staging_dir: Path
    store_dir: Path
    db_root: Path
    allowlist: List[str] = field(default_factory=list)  # bos = hicbir registry'ye baglanilmaz
    docker_config_dir: Optional[str] = None
    platform: str = "linux/amd64"
    max_bytes: int = 1536 * 1024 * 1024
    max_layers: int = 120
    min_free_bytes: int = 3 * 1024**3
    resolve_interval_hours: float = 24
    max_resolutions: int = 300
    max_pulls: int = 5
    pull_timeout: int = 900
    scan_timeout: int = 600
    db_max_age_seconds: int = 72 * 3600
    unreferenced_retention_days: int = 14

    @classmethod
    def from_settings(cls, s: Any) -> "ImageCfg":
        return cls(
            staging_dir=Path(s.staging_dir), store_dir=Path(s.image_store_dir), db_root=Path(s.trivy_db_dir),
            allowlist=parse_allowlist(s.image_registry_allowlist), docker_config_dir=s.image_registry_docker_config_dir or None,
            platform=s.image_platform, max_bytes=s.image_max_compressed_bytes, max_layers=s.image_max_layers,
            min_free_bytes=s.image_min_free_bytes, resolve_interval_hours=s.image_resolve_interval_hours,
            max_resolutions=s.image_max_resolutions_per_cycle, max_pulls=s.image_max_pulls_per_cycle,
            pull_timeout=s.image_pull_timeout_seconds, scan_timeout=s.image_scan_timeout_seconds,
            db_max_age_seconds=s.trivy_db_max_age_seconds, unreferenced_retention_days=s.image_unreferenced_sbom_retention_days,
        )


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _hex(digest: str) -> str:
    return digest.split(":", 1)[1]


# --- 1. etiket -> digest -------------------------------------------------------------


def resolve_refs(session: Session, cfg: ImageCfg, reg: Any = registry_mod) -> Dict[str, int]:
    cutoff = _now() - dt.timedelta(hours=cfg.resolve_interval_hours)
    rows = session.execute(
        select(RepoImageRef).where(
            RepoImageRef.is_current.is_(True), RepoImageRef.status == "resolved", RepoImageRef.image_name.is_not(None),
        ).order_by(RepoImageRef.id)
    ).scalars().all()
    by_name: Dict[str, List[RepoImageRef]] = {}
    for r in rows:
        if r.digest is None or r.digest_resolved_at is None or r.digest_resolved_at < cutoff:
            by_name.setdefault(r.image_name, []).append(r)
    stats = {"names": len(by_name), "resolved": 0, "failed": 0, "deferred": 0}
    for i, (name, refs) in enumerate(by_name.items()):
        if i >= cfg.max_resolutions:
            stats["deferred"] += len(by_name) - i
            break
        try:
            digest = reg.resolve_digest(name, cfg.allowlist, cfg.docker_config_dir)
        except RegistryError as exc:
            stats["failed"] += 1
            for r in refs:  # bilinen digest KORUNUR (gecici hata referansi dusurmez)
                r.resolve_error = exc.code if not exc.detail else f"{exc.code}: {exc.detail}"[:300]
            continue
        stats["resolved"] += 1
        now = _now()
        for r in refs:
            r.digest, r.digest_resolved_at, r.resolve_error = digest, now, None
    return stats


# --- 2. cekim + envanter -------------------------------------------------------------


def _representative_ref(session: Session, digest: str) -> Optional[str]:
    name = session.execute(
        select(RepoImageRef.image_name).where(
            RepoImageRef.digest == digest, RepoImageRef.is_current.is_(True), RepoImageRef.image_name.is_not(None)
        ).order_by(RepoImageRef.id).limit(1)
    ).scalar_one_or_none()
    return name


def referenced_digests(session: Session) -> List[str]:
    return list(session.execute(
        select(RepoImageRef.digest).where(RepoImageRef.is_current.is_(True), RepoImageRef.digest.is_not(None)).distinct()
    ).scalars().all())


def _mark_not_assessed(img: Image, reason: str, detail: str = "") -> None:
    img.status, img.not_assessed_reason = "not_assessed", reason[:100]
    img.last_error = detail[:300] or None


def _mark_failed(img: Image, error: str) -> None:
    img.pull_attempts = (img.pull_attempts or 0) + 1
    img.last_error = error[:300]
    if img.pull_attempts >= MAX_PULL_ATTEMPTS:
        _mark_not_assessed(img, ERR_PULL_FAILED, error)
    else:
        img.status = "failed"


def _due_for_attempt(img: Image, now: dt.datetime) -> bool:
    age = (now - (img.updated_at or now)).total_seconds() / 3600
    if img.status == "ready":
        return False
    if img.status == "not_assessed":
        return age >= DEFINITIVE_RETRY_HOURS
    if img.status == "failed":
        return age >= FAILED_RETRY_HOURS
    return True  # pending


def acquire_image(session: Session, cfg: ImageCfg, digest: str, reg: Any = registry_mod, run_job: Any = run_worker_job) -> str:
    """Donen: sonuc etiketi ('ready'|'not_assessed'|'failed'|'deferred'|'skipped')."""
    img = session.get(Image, digest)
    now = _now()
    if img is None:
        img = Image(digest=digest, status="pending")
        session.add(img)
        session.flush()
    if not _due_for_attempt(img, now):
        return "skipped"
    repo_ref = _representative_ref(session, digest)
    if repo_ref is None:
        return "skipped"
    cfg.store_dir.mkdir(parents=True, exist_ok=True)
    if shutil.disk_usage(cfg.store_dir).free < cfg.min_free_bytes:
        img.last_error = ERR_INSUFFICIENT_DISK
        return "deferred"  # deneme sayilmaz; yer acilinca tekrar

    dest = cfg.store_dir / _hex(digest)
    try:
        info = reg.check_image_limits(repo_ref, digest, cfg.allowlist, cfg.platform, cfg.max_bytes, cfg.max_layers, cfg.docker_config_dir)
        img.size_bytes = info.total_bytes
        reg.pull_oci_layout(repo_ref, digest, dest, cfg.allowlist, cfg.platform, cfg.docker_config_dir, cfg.pull_timeout)
        if dir_size_bytes(dest) > int(cfg.max_bytes * 1.1):
            raise RegistryError(registry_mod.ERR_TOO_LARGE, "pulled_dir_exceeds_limit")
        result = run_job(
            cfg.staging_dir, WorkerJob(job_id=hashlib.sha1(digest.encode()).hexdigest()[:16], job_kind="trivy_image_sbom", image_dir=_hex(digest)),
            None, cfg.scan_timeout + 30,
        )
    except RegistryError as exc:
        if exc.code in DEFINITIVE_ERRORS:
            _mark_not_assessed(img, exc.code, exc.detail)
            return "not_assessed"
        _mark_failed(img, f"{exc.code}: {exc.detail}")
        return "failed"
    except RuntimeError as exc:  # worker zaman asimi
        _mark_failed(img, str(exc))
        return "failed"
    finally:
        shutil.rmtree(dest, ignore_errors=True)  # imaj icerigi HER DURUMDA silinir (yalniz envanter kalir)

    if result.exit_code != 0:
        _mark_failed(img, f"{ERR_SBOM_FAILED}: exit={result.exit_code} {result.stderr_tail[-150:]}")
        return "failed"
    try:
        clean = sanitize_cyclonedx(result.stdout)
    except ValueError as exc:
        _mark_failed(img, f"{ERR_SBOM_FAILED}: {exc}")
        return "failed"
    img.sbom_gz = gzip.compress(clean)
    img.sbom_sha256 = hashlib.sha256(clean).hexdigest()
    img.component_count = count_sbom_components(clean)
    img.status, img.not_assessed_reason, img.last_error, img.pull_attempts = "ready", None, None, 0
    img.pulled_at = now
    return "ready"


# --- 3. eslestirme -------------------------------------------------------------------


@dataclass
class MatchOutcome:
    status: str  # 'success' | 'partial' | 'failed'
    findings: int = 0
    reason: Optional[str] = None


def sanity_check(img: Image, report: ParsedImageReport) -> Optional[str]:
    """Bos/zehirli cikti RESOLVED'a donusmesin: None = gecti, aksi halde partial nedeni."""
    if (img.component_count or 0) > 0 and report.result_count == 0:
        return "empty_results_for_nonempty_inventory"
    if img.os_family and report.os_family and img.os_family != report.os_family:
        return "os_family_changed"
    if img.os_family and not report.os_family:
        return "os_lost"
    return None


def match_image(session: Session, cfg: ImageCfg, img: Image, db: DbInfo, run_job: Any = run_worker_job) -> MatchOutcome:
    run = ScanRun(
        run_type="image_scan", repo_id=None, status="failed", scanner_name="trivy", advisory_db_as_of=db.updated_at,
        details={"digest": img.digest, "db_version": db.version}, started_at=_now(),
    )
    session.add(run)
    session.flush()
    try:
        sbom = gzip.decompress(img.sbom_gz or b"")
        result = run_job(
            cfg.staging_dir,
            WorkerJob(job_id=hashlib.sha1(f"{img.digest}{db.version}".encode()).hexdigest()[:16], job_kind="trivy_sbom_match",
                      input_filename="sbom.cdx.json", db_version=db.version),
            sbom, 150,
        )
        if result.exit_code != 0:
            raise ValueError(f"trivy_exit_{result.exit_code}: {result.stderr_tail[-150:]}")
        report = parse_vulnerability_report(result.stdout)
    except (RuntimeError, ValueError, OSError, EOFError) as exc:
        run.status, run.error, run.finished_at = "failed", str(exc)[:300], _now()
        img.last_match_status = "failed"
        img.last_error = str(exc)[:300]
        return MatchOutcome("failed", reason=str(exc)[:200])

    reason = sanity_check(img, report)
    fresh = db_is_fresh(db, cfg.db_max_age_seconds)
    if not fresh:
        reason = reason or "trivy_db_stale"
    scan_ok = reason is None
    is_baseline = img.last_matched_at is None
    stats, _created = ingest_image_findings(session, img.digest, run.id, scan_ok, report.vulns, is_baseline)
    run.status = "success" if scan_ok else "partial"
    run.finished_at = _now()
    run.details = {**(run.details or {}), "findings": len(report.vulns), "created": stats.created, "resolved": stats.resolved,
                   "reopened": stats.reopened, "partial_reason": reason}
    img.os_family, img.os_name, img.eosl = report.os_family or img.os_family, report.os_name or img.os_name, report.eosl
    img.last_matched_at, img.last_match_status, img.last_match_db_as_of = _now(), run.status, db.updated_at
    img.last_error = None if scan_ok else reason
    return MatchOutcome(run.status, len(report.vulns), reason)


def images_needing_match(session: Session, db: DbInfo, interval_hours: float = 6) -> List[Image]:
    cutoff = _now() - dt.timedelta(hours=interval_hours)
    digests = referenced_digests(session)
    if not digests:
        return []
    imgs = session.execute(select(Image).where(Image.digest.in_(digests), Image.status == "ready")).scalars().all()
    return [
        i for i in imgs
        if i.last_matched_at is None or i.last_match_db_as_of != db.updated_at or i.last_match_status != "success" or i.last_matched_at < cutoff
    ]


# --- 4/5. reconcile + temizlik -------------------------------------------------------


def reconcile(session: Session, cfg: ImageCfg) -> Dict[str, int]:
    refd = referenced_digests(session)
    reopened = reopen_referenced(session, refd)
    closed = resolve_unreferenced(session, refd, collection_ok=True)
    cutoff = _now() - dt.timedelta(days=cfg.unreferenced_retention_days)
    purged = 0
    stale = session.execute(
        select(Image).where(Image.sbom_gz.is_not(None), Image.digest.not_in(refd) if refd else true(), Image.updated_at < cutoff)
    ).scalars().all()
    for img in stale:
        img.sbom_gz, img.status = None, "pending"  # tekrar kullanilirsa yeniden cekilir
        purged += 1
    return {"reopened": reopened, "resolved_unreferenced": closed, "sbom_purged": purged}


def cleanup_store(cfg: ImageCfg, max_age_seconds: int = 3600) -> int:
    """Cokmeden kalan yarim cekimleri (1 saatten eski) sil."""
    if not cfg.store_dir.is_dir():
        return 0
    removed = 0
    import time

    for p in cfg.store_dir.iterdir():
        try:
            if p.is_dir() and time.time() - p.stat().st_mtime > max_age_seconds:
                shutil.rmtree(p, ignore_errors=True)
                removed += 1
        except OSError:
            pass
    return removed


def enqueue_image_ref_syncs(session: Session, max_per_cycle: int = 200) -> int:
    """Imaj referansi HIC toplanmamis aktif repolar icin hafif 'image_ref_sync' isleri (geri-doldurma).
    Idempotent anahtar: ayni repo icin ayni saat penceresinde tekrar eklenmez."""
    from orchestrator.jobs import build_idempotency_key, enqueue_job

    repos = session.execute(
        select(Repository.github_repo_id).where(
            Repository.is_active.is_(True), Repository.scan_excluded.is_(False), Repository.image_refs_synced_at.is_(None)
        ).limit(max_per_cycle)
    ).scalars().all()
    bucket = int(_now().timestamp() // 3600)
    n = 0
    for repo_id in repos:
        if enqueue_job(session, "image_ref_sync", build_idempotency_key("image_ref_sync", repo_id, str(bucket)), repo_id=repo_id, priority=60):
            n += 1
    return n


def run_image_cycle(
    cfg: ImageCfg, reg: Any = registry_mod, run_job: Any = run_worker_job, match_interval_hours: float = 6
) -> Dict[str, Any]:
    """Tam dongu. Her adim ayri transaction (uzun cekimler DB transaction'i tutmaz)."""
    summary: Dict[str, Any] = {"cleaned": cleanup_store(cfg)}
    with session_scope() as session:
        summary["backfill_enqueued"] = enqueue_image_ref_syncs(session)
        summary["resolve"] = resolve_refs(session, cfg, reg)
    with session_scope() as session:
        digests = referenced_digests(session)
    acquired = {"ready": 0, "not_assessed": 0, "failed": 0, "deferred": 0, "skipped": 0}
    attempts = 0
    for digest in digests:
        if attempts >= cfg.max_pulls:
            break
        with session_scope() as session:
            outcome = acquire_image(session, cfg, digest, reg, run_job)
        acquired[outcome] = acquired.get(outcome, 0) + 1
        if outcome in ("ready", "not_assessed", "failed"):
            attempts += 1
    summary["acquire"] = acquired

    db = current_db(cfg.db_root)
    matched = {"success": 0, "partial": 0, "failed": 0}
    if db is None:
        summary["match_skipped"] = "trivy_db_missing"
    else:
        with session_scope() as session:
            todo = [i.digest for i in images_needing_match(session, db, match_interval_hours)]
        for digest in todo:
            with session_scope() as session:
                img = session.get(Image, digest)
                if img is None or img.sbom_gz is None:
                    continue
                outcome = match_image(session, cfg, img, db, run_job)
            matched[outcome.status] = matched.get(outcome.status, 0) + 1
    summary["match"] = matched
    with session_scope() as session:
        summary["reconcile"] = reconcile(session, cfg)
        summary["enrich"] = enrich_image_findings(session)
        summary["images"] = image_status_counts(session)
    return summary


def image_status_counts(session: Session) -> Dict[str, int]:
    rows = session.execute(select(Image.status, func.count()).group_by(Image.status)).all()
    return {s: c for s, c in rows}
