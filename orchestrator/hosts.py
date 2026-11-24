"""Host OS CVE hatti (V3-3 S3/S4/S6), orchestrator tarafi. SSH anahtari BURADA YOK: executor ham cikti
`host_scans.raw_output`a yazar; burada ayristirilir (katı parser), SBOM uretilir, worker'da Trivy ile
eslestirilir, bulgular lifecycle kurallariyla yazilir.

S6 sanity gate -- asagidakilerden biri varsa tarama 'partial' olur ve HICBIR bulgu kapanmaz
(yeni bulgular yine eklenir):
  * cikti sema disi / OS tespit edilemedi / desteklenmeyen OS  -> 'failed' (hic ingest yok)
  * paket sayisi onceki taramaya gore makul aralikta degil (0.5x-2x; onceki >= 20 ise)
  * OS ailesi onceki taramadan farkli
  * advisory DB (Trivy) bayat
  * eslestirme ciktisi bos/zehirli (imajdakiyle ayni sanity_check)
Her taramanin envanteri (SBOM, host basina son N) saklanir: yeni CVE cikinca hostlara BAGLANMADAN
yeniden eslestirilir ('hangi sunucular etkilenir').
"""

from __future__ import annotations

import datetime as dt
import gzip
import hashlib
import json
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from adapters.trivy_image import parse_vulnerability_report
from core.db import session_scope
from core.host_collector import (
    CollectorError, HostSnapshot, build_host_sbom, filter_kernel_packages, mark_third_party, parse_collector_output, trivy_os_for,
)
from core.image_model import (
    enrich_asset_findings, host_fix_fn, ingest_asset_findings,
)
from core.models import Host, HostFinding, HostFindingEvent, HostScan, ScanRun
from core.worker_protocol import WorkerJob
from orchestrator.trivy_db import DbInfo, current_db, db_is_fresh
from orchestrator.worker_runner import run_worker_job

LOG = logging.getLogger(__name__)

PACKAGE_MIN_RATIO, PACKAGE_MAX_RATIO = 0.5, 2.0
PACKAGE_RATIO_MIN_BASELINE = 20
MAX_THIRD_PARTY_LISTED = 200


@dataclass
class HostCfg:
    staging_dir: Path
    db_root: Path
    db_max_age_seconds: int = 72 * 3600
    match_interval_hours: float = 6
    keep_scans: int = 3

    @classmethod
    def from_settings(cls, s: Any) -> "HostCfg":
        return cls(Path(s.staging_dir), Path(s.trivy_db_dir), s.trivy_db_max_age_seconds, s.host_match_interval_hours, s.host_sbom_keep_scans)


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _previous_package_count(session: Session, host_id: int, before_scan_id: int) -> Optional[int]:
    return session.execute(
        select(HostScan.package_count).where(
            HostScan.host_id == host_id, HostScan.id < before_scan_id, HostScan.status.in_(["success", "partial"]),
            HostScan.package_count.is_not(None),
        ).order_by(HostScan.id.desc()).limit(1)
    ).scalar_one_or_none()


def parse_stage_gate(snap: HostSnapshot, previous_os_id: Optional[str], kept_count: int, previous_count: Optional[int]) -> Optional[str]:
    """Ayristirma asamasinin sanity gate'i. None = gecti, aksi halde partial nedeni.
    `previous_os_id`: host kaydina YENI OS yazilmadan ONCE okunan deger (yoksa karsilastirma anlamsiz olurdu)."""
    if previous_os_id and snap.os_id != previous_os_id:
        return "os_family_changed"
    if previous_count and previous_count >= PACKAGE_RATIO_MIN_BASELINE:
        ratio = kept_count / previous_count
        if ratio < PACKAGE_MIN_RATIO or ratio > PACKAGE_MAX_RATIO:
            return "package_count_out_of_range"
    return None


def process_collected(session: Session, scan: HostScan, host: Host) -> str:
    """'collected' taramayi ayristirir -> SBOM + sayilar; sonuc: 'parsed' | 'failed'."""
    raw = (scan.raw_output or "").encode("utf-8", errors="replace")
    try:
        snap = parse_collector_output(raw)
    except CollectorError as exc:
        scan.status, scan.error, scan.raw_output, scan.finished_at = "failed", f"collector_output_invalid: {exc}"[:300], None, _now()
        host.last_collect_status, host.last_collect_error = "failed", scan.error
        return "failed"
    previous_os_id = host.os_id
    host.os_id, host.os_version_id, host.os_pretty, host.kernel = snap.os_id, snap.os_version_id, snap.os_pretty, snap.kernel
    if trivy_os_for(snap) is None:
        scan.status, scan.error, scan.raw_output, scan.finished_at = "failed", "os_unsupported", None, _now()
        scan.package_count = len(snap.packages)
        scan.details = {"os_id": snap.os_id, "os_version_id": snap.os_version_id}
        return "failed"
    mark_third_party(snap)
    kept, ignored = filter_kernel_packages(snap)
    third = [p for p in kept if p.third_party]
    assessed = [p for p in kept if not p.third_party]
    prev = _previous_package_count(session, host.id, scan.id)
    gate = parse_stage_gate(snap, previous_os_id, len(kept), prev)
    sbom = build_host_sbom(snap, assessed)
    scan.package_count, scan.ignored_kernel_count, scan.third_party_count = len(kept), ignored, len(third)
    scan.third_party_packages = [{"name": p.name, "version": p.version[:80], "reason": p.third_party_reason} for p in third[:MAX_THIRD_PARTY_LISTED]]
    scan.sbom_gz = gzip.compress(sbom)
    scan.details = {
        "os_id": snap.os_id, "os_version_id": snap.os_version_id, "kernel": snap.kernel, "invalid_lines": snap.invalid_lines,
        "assessed_packages": len(assessed), "gate_reason": gate, "raw_sha256": hashlib.sha256(raw).hexdigest(),
    }
    scan.raw_output = None  # ham metin islendi: saklama
    scan.status = "partial" if gate else "success"  # esleme asamasi nihai durumu belirler
    return "parsed"


def match_host_scan(session: Session, cfg: HostCfg, scan: HostScan, host: Host, db: DbInfo, run_job: Any = run_worker_job) -> str:
    """Saklanan SBOM'u eslestir ve bulgulari yaz. Donen: 'success' | 'partial' | 'failed'."""
    run = ScanRun(run_type="host_scan", repo_id=None, status="failed", scanner_name="trivy", advisory_db_as_of=db.updated_at,
                  details={"host_id": host.id, "scan_id": scan.id, "db_version": db.version}, started_at=_now())
    session.add(run)
    session.flush()
    try:
        sbom = gzip.decompress(scan.sbom_gz or b"")
        result = run_job(
            cfg.staging_dir,
            WorkerJob(job_id=hashlib.sha1(f"h{host.id}{scan.id}{db.version}".encode()).hexdigest()[:16], job_kind="trivy_sbom_match",
                      input_filename="sbom.cdx.json", db_version=db.version),
            sbom, 150,
        )
        if result.exit_code != 0:
            raise ValueError(f"trivy_exit_{result.exit_code}: {result.stderr_tail[-150:]}")
        report = parse_vulnerability_report(result.stdout)
    except (RuntimeError, ValueError, OSError, EOFError) as exc:
        run.status, run.error, run.finished_at = "failed", str(exc)[:300], _now()
        scan.details = {**(scan.details or {}), "match_error": str(exc)[:200]}
        scan.last_matched_at = _now()
        return "failed"

    reasons: List[str] = []
    gate = (scan.details or {}).get("gate_reason")
    if gate:
        reasons.append(gate)
    assessed = (scan.details or {}).get("assessed_packages") or 0
    if assessed > 0 and report.result_count == 0:
        reasons.append("empty_results_for_nonempty_inventory")
    expected_family = {"debian": "debian", "ubuntu": "ubuntu", "rhel": "redhat"}.get(host.os_id or "")
    if expected_family and report.os_family and report.os_family != expected_family:
        reasons.append("os_family_mismatch")
    if not db_is_fresh(db, cfg.db_max_age_seconds):
        reasons.append("trivy_db_stale")
    is_baseline = not session.execute(select(HostFinding.id).where(HostFinding.host_id == host.id).limit(1)).first()
    ok = not reasons
    stats, _created = ingest_asset_findings(
        session, HostFinding, HostFindingEvent, "host_id", host.id, run.id, ok, report.vulns, is_baseline, fix_fn=host_fix_fn(host.os_id)
    )
    status = "success" if ok else "partial"
    run.status, run.finished_at = status, _now()
    run.details = {**(run.details or {}), "findings": len(report.vulns), "created": stats.created, "resolved": stats.resolved,
                   "reopened": stats.reopened, "partial_reasons": reasons}
    scan.status, scan.finished_at, scan.last_matched_at, scan.last_match_db_as_of = status, _now(), _now(), db.updated_at
    scan.details = {**(scan.details or {}), "partial_reasons": reasons}
    host.eosl = report.eosl
    host.last_collect_error = None if ok else ";".join(reasons)[:300]
    if ok:
        host.last_success_scan_at = _now()
    return status


def hosts_needing_rematch(session: Session, db: DbInfo, interval_hours: float) -> List[int]:
    """Her host'un EN SON SBOM'lu taramasi: yeni DB / eski eslestirme / basarisiz eslestirme -> yeniden eslestir (SSH'siz)."""
    cutoff = _now() - dt.timedelta(hours=interval_hours)
    out: List[int] = []
    for host_id in session.execute(select(Host.id).where(Host.enabled.is_(True))).scalars().all():
        scan = session.execute(
            select(HostScan).where(HostScan.host_id == host_id, HostScan.sbom_gz.is_not(None), HostScan.status.in_(["success", "partial"]))
            .order_by(HostScan.id.desc()).limit(1)
        ).scalar_one_or_none()
        if scan is None:
            continue
        if scan.last_matched_at is None or scan.last_match_db_as_of != db.updated_at or scan.last_matched_at < cutoff:
            out.append(scan.id)
    return out


def purge_old_inventories(session: Session, keep: int) -> int:
    n = 0
    for host_id in session.execute(select(Host.id)).scalars().all():
        ids = session.execute(
            select(HostScan.id).where(HostScan.host_id == host_id, HostScan.sbom_gz.is_not(None)).order_by(HostScan.id.desc())
        ).scalars().all()
        for old_id in ids[keep:]:
            old = session.get(HostScan, old_id)
            old.sbom_gz = None
            n += 1
    return n


def run_host_cycle(cfg: HostCfg, run_job: Any = run_worker_job) -> Dict[str, Any]:
    """Tam dongu (her adim ayri transaction)."""
    summary: Dict[str, Any] = {"parsed": 0, "failed": 0}
    with session_scope() as session:
        pending = session.execute(select(HostScan.id).where(HostScan.status == "collected").order_by(HostScan.id).limit(200)).scalars().all()
    db = current_db(cfg.db_root)
    match = {"success": 0, "partial": 0, "failed": 0}
    for scan_id in pending:
        with session_scope() as session:
            scan = session.get(HostScan, scan_id)
            host = session.get(Host, scan.host_id)
            if host is None:
                scan.status, scan.error, scan.raw_output = "failed", "host_deleted", None
                continue
            outcome = process_collected(session, scan, host)
            summary["parsed" if outcome == "parsed" else "failed"] += 1
            if outcome == "parsed" and db is not None:
                match[match_host_scan(session, cfg, scan, host, db, run_job)] += 1
    if db is None:
        summary["match_skipped"] = "trivy_db_missing"
    else:
        with session_scope() as session:
            todo = hosts_needing_rematch(session, db, cfg.match_interval_hours)
        for scan_id in todo:
            with session_scope() as session:
                scan = session.get(HostScan, scan_id)
                if scan is None or scan.sbom_gz is None or scan.status == "collected":
                    continue
                host = session.get(Host, scan.host_id)
                match[match_host_scan(session, cfg, scan, host, db, run_job)] += 1
    summary["match"] = match
    with session_scope() as session:
        summary["purged"] = purge_old_inventories(session, cfg.keep_scans)
        summary["enrich"] = enrich_asset_findings(session, HostFinding, HostFindingEvent)
    return summary
