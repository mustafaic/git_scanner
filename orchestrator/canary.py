"""R7 uctan uca canary: hat HALA bulgu uretiyor mu?

Her gun SENTETIK bir bilesen + SENTETIK bir advisory enjekte edilir ve tum
yol calistirilir: SBOM -> worker (gercek osv-scanner, izole) -> parse ->
Finding insasi -> DB'ye ingest. Uretmezse sistem sagligi alarmi.

Uretim verisini KIRLETMEZ:
  * advisory ayri bir offline DB dizinindedir (<db_cache>/canary/...), gercek
    OSV DB'sine KARISMAZ (worker `db_profile="canary"` ile o dizini kullanir);
  * ingest bir SAVEPOINT icinde yapilir ve HER ZAMAN geri alinir
    (repo_id = CANARY_REPO_ID, hicbir kalici satir kalmaz);
  * advisory kimligi bilerek CVE/GHSA ONEKI TASIMAZ ("CANARY-...") -- boylece
    ayni gunluk calistirma, hattin onek-bagimsiz oldugunu da kanitlar.
"""

from __future__ import annotations

import datetime as dt
import io
import json
import logging
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from core.finding_model import STATUS_OPEN, build_findings_for_component, ingest_lockfile_findings
from core.lockfile_parser import ParsedComponent
from core.models import Finding, ScanRun, SystemHeartbeat
from orchestrator.matching import build_synthetic_sbom, run_osv_scan_job

LOG = logging.getLogger(__name__)

CANARY_REPO_ID = -1
CANARY_LOCKFILE = "canary/package-lock.json"
CANARY_PACKAGE = "scanner-canary-pkg"
CANARY_VERSION = "1.0.0"
CANARY_ADVISORY_ID = "CANARY-2026-0001"
CANARY_DB_PROFILE = "canary"
CANARY_HEARTBEAT = "canary"
CANARY_FAILED_HEARTBEAT = "canary_failed"


def canary_advisory() -> Dict[str, Any]:
    return {
        "schema_version": "1.6.0", "id": CANARY_ADVISORY_ID,
        "published": "2026-01-01T00:00:00Z", "modified": "2026-01-01T00:00:00Z",
        "summary": "Scanner end-to-end canary (synthetic, never a real vulnerability)",
        "details": "Injected daily by the canary job into an isolated offline DB.",
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        "affected": [{
            "package": {"ecosystem": "npm", "name": CANARY_PACKAGE},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "9.9.9"}]}],
        }],
    }


def write_canary_db(db_cache_dir: Path) -> Path:
    """<db_cache>/canary/osv-scalibr/npm/all.zip (gercek DB'den AYRI dizin)."""
    target_dir = db_cache_dir / CANARY_DB_PROFILE / "osv-scalibr" / "npm"
    target_dir.mkdir(parents=True, exist_ok=True)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(f"{CANARY_ADVISORY_ID}.json", json.dumps(canary_advisory()))
    tmp = target_dir / "all.zip.tmp"
    tmp.write_bytes(buf.getvalue())
    tmp.replace(target_dir / "all.zip")
    return target_dir / "all.zip"


@dataclass
class CanaryResult:
    ok: bool
    stage: str  # hangi asamada durdu ('worker','match','build','ingest') veya 'ok'
    detail: str = ""
    checks: Dict[str, bool] = field(default_factory=dict)


def run_canary(session: Session, staging_dir: Path, osv_binary_path: str, db_cache_dir: str) -> CanaryResult:
    """Tum yolu calistirir; HER ZAMAN geri alinan bir savepoint icinde DB'ye yazar."""
    checks: Dict[str, bool] = {}
    try:
        write_canary_db(Path(db_cache_dir))
    except OSError as exc:
        return CanaryResult(False, "setup", f"canary DB yazilamadi: {exc}", checks)

    sbom = build_synthetic_sbom([("npm", CANARY_PACKAGE, CANARY_VERSION, f"pkg:npm/{CANARY_PACKAGE}@{CANARY_VERSION}")])
    try:
        exit_code, matches = run_osv_scan_job(
            staging_dir, osv_binary_path, db_cache_dir, "bom.json", sbom, db_profile=CANARY_DB_PROFILE
        )
    except Exception as exc:  # noqa: BLE001
        return CanaryResult(False, "worker", f"worker/osv-scanner calismadi: {exc}", checks)
    checks["worker_ran"] = exit_code in (0, 1)
    if not checks["worker_ran"]:
        return CanaryResult(False, "worker", f"osv-scanner exit_code={exit_code}", checks)

    match = next((m for m in matches if m.name == CANARY_PACKAGE and m.vulnerabilities), None)
    checks["advisory_matched"] = match is not None
    if match is None:
        return CanaryResult(False, "match", "sentetik advisory eslesmedi (hat bulgu URETMIYOR)", checks)
    checks["non_cve_id_preserved"] = any(v.canonical_id == CANARY_ADVISORY_ID for v in match.vulnerabilities)

    component = ParsedComponent("npm", CANARY_PACKAGE, CANARY_VERSION, "prod", "direct", f"pkg:npm/{CANARY_PACKAGE}@{CANARY_VERSION}")
    built = build_findings_for_component(CANARY_REPO_ID, component, match)
    for bf in built:
        bf.lockfile_path = CANARY_LOCKFILE
    checks["finding_built"] = bool(built) and built[0].canonical_vulnerability_id == CANARY_ADVISORY_ID
    if not checks["finding_built"]:
        return CanaryResult(False, "build", "Finding insa edilemedi", checks)

    # DB yolu: savepoint + HER ZAMAN rollback.
    nested = session.begin_nested()
    try:
        run = ScanRun(run_type="immediate_match", repo_id=CANARY_REPO_ID, lockfile_path=CANARY_LOCKFILE,
                      scanner_name="canary", status="success")
        session.add(run)
        session.flush()
        ingest_lockfile_findings(session, CANARY_REPO_ID, CANARY_LOCKFILE, run.id, "success", built, is_baseline=True)
        stored = session.execute(
            select(Finding).where(Finding.repo_id == CANARY_REPO_ID, Finding.canonical_vulnerability_id == CANARY_ADVISORY_ID)
        ).scalar_one_or_none()
        checks["finding_persisted"] = stored is not None and stored.lifecycle_status == STATUS_OPEN
        # Zorunlu: canary bulgusu kalici OLMAMALI.
        nested.rollback()
        leftover = session.execute(select(Finding.id).where(Finding.repo_id == CANARY_REPO_ID).limit(1)).first()
        checks["no_production_pollution"] = leftover is None
    except Exception as exc:  # noqa: BLE001
        if nested.is_active:
            nested.rollback()
        return CanaryResult(False, "ingest", f"DB ingest basarisiz: {exc}", checks)
    if not (checks["finding_persisted"] and checks["no_production_pollution"]):
        return CanaryResult(False, "ingest", "ingest dogrulanamadi/izolasyon bozuldu", checks)
    return CanaryResult(True, "ok", "", checks)


def record_canary_result(session: Session, result: CanaryResult, now: Optional[dt.datetime] = None) -> None:
    """Basari: `canary` heartbeat'i guncellenir, `canary_failed` SILINIR.
    Basarisizlik: `canary_failed` satiri yazilir (panelde/watchdog'da gorunur
    alarm); `canary` heartbeat'i GUNCELLENMEZ (yas artar)."""
    from sqlalchemy import delete
    from sqlalchemy.dialects.postgresql import insert as pg_insert

    now = now or dt.datetime.now(dt.timezone.utc)
    detail = {"ok": result.ok, "stage": result.stage, "detail": result.detail[:500], "checks": result.checks}

    def upsert(component: str) -> None:
        session.execute(
            pg_insert(SystemHeartbeat).values(component=component, last_success_at=now, detail=detail)
            .on_conflict_do_update(index_elements=[SystemHeartbeat.component], set_={"last_success_at": now, "detail": detail})
        )

    if result.ok:
        upsert(CANARY_HEARTBEAT)
        session.execute(delete(SystemHeartbeat).where(SystemHeartbeat.component == CANARY_FAILED_HEARTBEAT))
    else:
        upsert(CANARY_FAILED_HEARTBEAT)
        LOG.error("CANARY BASARISIZ (asama=%s): %s -- hat bulgu uretmiyor olabilir", result.stage, result.detail)
