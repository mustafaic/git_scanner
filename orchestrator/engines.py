"""K4: saklanan bir envanterin tum etkin OS motorlariyla eslestirilmesi (imaj + sunucu ortak yolu).

Trivy ana motordur (basarisizligi tum taramayi 'failed' yapar). Grype etkinse ve calisamaz / DB'si bayat /
isletim sistemini tanimazsa tarama 'partial' olur: Trivy bulgulari yine yazilir, HICBIR bulgu kapanmaz."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any, List, Optional, Set

from adapters.grype import ENGINE as GRYPE, parse_report as parse_grype_report
from adapters.trivy_image import ParsedImageReport, ParsedVuln, parse_vulnerability_report
from core.engine_union import merge_engines
from core.sbom_dialect import PackageIndex, os_packages, to_grype_sbom
from core.worker_protocol import WorkerJob
from orchestrator.trivy_db import DbInfo, db_is_fresh

TRIVY = "trivy"
# Trivy isletim sistemi ailesi -> Grype'in bildirdigi distro adi (dogrulanan aileler).
_DISTRO_FOR_FAMILY = {"debian": "debian", "ubuntu": "ubuntu", "redhat": "redhat", "alpine": "alpine"}


@dataclass
class EngineSettings:
    grype_enabled: bool = False
    grype_db: Optional[DbInfo] = None
    grype_db_max_age_seconds: int = 120 * 3600


@dataclass
class EngineResult:
    report: ParsedImageReport  # Trivy'nin OS meta verisi / sonuc sayisi
    vulns: List[ParsedVuln]  # birlesim
    index: PackageIndex
    engines_ok: Set[str] = field(default_factory=set)  # kapatma karari verebilecek motorlar
    reasons: List[str] = field(default_factory=list)  # bos degilse tarama 'partial'
    details: dict = field(default_factory=dict)


def _job_id(prefix: str, version: str) -> str:
    return hashlib.sha1(f"{prefix}|{version}".encode()).hexdigest()[:16]


def match_inventory(
    staging_dir: Any, sbom: bytes, db: DbInfo, db_max_age_seconds: int, engines: EngineSettings, run_job: Any,
    job_prefix: str, expected_family: Optional[str] = None,
) -> EngineResult:
    """Trivy calisamazsa / ciktisi bozuksa ValueError ya da RuntimeError firlatir."""
    result = run_job(
        staging_dir,
        WorkerJob(job_id=_job_id(job_prefix, db.version), job_kind="trivy_sbom_match", input_filename="sbom.cdx.json",
                  db_version=db.version),
        sbom, 150,
    )
    if result.exit_code != 0:
        raise ValueError(f"trivy_exit_{result.exit_code}: {result.stderr_tail[-150:]}")
    report = parse_vulnerability_report(result.stdout)
    index = PackageIndex(os_packages(sbom))
    out = EngineResult(report=report, vulns=report.vulns, index=index)
    if db_is_fresh(db, db_max_age_seconds):
        out.engines_ok.add(TRIVY)
    else:
        out.reasons.append("trivy_db_stale")
    if not engines.grype_enabled:
        return out

    converted = to_grype_sbom(sbom)
    if converted is None:  # OS paketi / isletim sistemi yok: ikinci motorun eslestirecegi bir sey yok
        out.engines_ok.add(GRYPE)
        out.details["grype"] = "not_applicable"
        return out
    grype_db = engines.grype_db
    if grype_db is None:
        out.reasons.append("grype_db_missing")
        return out
    try:
        second = run_job(
            staging_dir,
            WorkerJob(job_id=_job_id(job_prefix, grype_db.version), job_kind="grype_sbom_match",
                      input_filename="sbom.grype.json", db_version=grype_db.version),
            converted, 180,
        )
        if second.exit_code != 0:
            raise ValueError(f"grype_exit_{second.exit_code}: {second.stderr_tail[-150:]}")
        grype_report = parse_grype_report(second.stdout)
    except (RuntimeError, ValueError, OSError) as exc:
        out.reasons.append("grype_failed")
        out.details["grype_error"] = str(exc)[:200]
        return out
    family = expected_family or report.os_family
    expected = _DISTRO_FOR_FAMILY.get(family or "")
    out.vulns = merge_engines(report.vulns, grype_report.vulns, index)
    out.details.update(grype_db=grype_db.version, grype_findings=len(grype_report.vulns), grype_cpe_skipped=grype_report.skipped_cpe)
    if not grype_report.distro or (expected and grype_report.distro != expected):
        out.reasons.append("grype_distro_mismatch")
    elif not db_is_fresh(grype_db, engines.grype_db_max_age_seconds):
        out.reasons.append("grype_db_stale")
    else:
        out.engines_ok.add(GRYPE)
    return out
