"""Gunluk ozet bildiriminin sayilari (e-posta + Teams). SADECE sayi uretir: repo/paket/CVE/host adi ASLA
girmez (docs/THREAT_MODEL.md madde 9). Yalniz CVSS >= HIGH_CVSS_MIN bulgular sayilir.

Kural panel sayfalariyla ayni: ACIK = OPEN/IN_PROGRESS/REOPENED (baseline dahil), KAPANAN = RESOLVED ve
`resolved_at` pencere icinde. CVSS skoru olmayan bulgu (skor yok) 7+ sayilmaz; KEV tek basina bu ozete girmez."""

from __future__ import annotations

import datetime as dt
from typing import Any, Dict, Optional

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from core.models import Finding, HostFinding, HostScan, ImageFinding, ImageInstance, ScanRun

HIGH_CVSS_MIN = 7.0
OPEN_STATUSES = ("OPEN", "IN_PROGRESS", "REOPENED")
CATEGORY_LABELS = {"repos": "Repolar", "images": "Docker imajları", "servers": "Sunucular"}
_MODELS = {"repos": Finding, "images": ImageFinding, "servers": HostFinding}


def _high_counts(session: Session, model: Any, since: dt.datetime) -> Dict[str, int]:
    high = model.severity_cvss_score >= HIGH_CVSS_MIN
    still_open = session.execute(
        select(func.count()).select_from(model).where(high, model.lifecycle_status.in_(OPEN_STATUSES))
    ).scalar_one()
    closed = session.execute(
        select(func.count()).select_from(model).where(high, model.lifecycle_status == "RESOLVED", model.resolved_at >= since)
    ).scalar_one()
    return {"closed": closed, "open": still_open}


def digest_counts(session: Session, since: dt.datetime, *, images: bool, servers: bool) -> Dict[str, Any]:
    """{'repos': {...}, 'images': {...}|None, 'servers': {...}|None, 'not_scanned': {...}}.
    Kapali kategori None: taranmayan alan "0 acik" gibi gosterilmez ('taranamayan != temiz')."""
    wanted = {"repos": True, "images": images, "servers": servers}
    counts: Dict[str, Any] = {key: _high_counts(session, _MODELS[key], since) if on else None for key, on in wanted.items()}
    not_scanned: Dict[str, int] = {
        "repo_scans": session.execute(
            select(func.count()).select_from(ScanRun).where(ScanRun.status.in_(["failed", "partial"]), ScanRun.started_at >= since)
        ).scalar_one(),
    }
    if servers:
        not_scanned["host_collections"] = session.execute(
            select(func.count()).select_from(HostScan).where(HostScan.status == "collect_failed", HostScan.started_at >= since)
        ).scalar_one()
    if images:
        not_scanned["containers"] = session.execute(
            select(func.count()).select_from(ImageInstance)
            .where(ImageInstance.running.is_(True), ImageInstance.platform_digest.is_(None))
        ).scalar_one()
    counts["not_scanned"] = not_scanned
    return counts


def build_digest(counts: Dict[str, Any], as_of: Optional[dt.date] = None, panel_url: Optional[str] = None) -> Dict[str, str]:
    """Sade metin: kategori basina 'Kapanan' ve 'Hâlâ açık' (yalniz CVSS >= 7). Taranamayan bir sey varsa
    tek uyari satiri eklenir (yoksa satir hic yok)."""
    as_of = as_of or dt.datetime.now(dt.timezone.utc).date()
    lines = [f"Yalnızca CVSS {HIGH_CVSS_MIN:g} ve üzeri açıklar."]
    for key, label in CATEGORY_LABELS.items():
        part = counts.get(key)
        if part is None:
            continue
        lines += ["", label, f"  Kapanan: {part['closed']}", f"  Hâlâ açık: {part['open']}"]
    ns = counts.get("not_scanned") or {}
    gaps = []
    if ns.get("repo_scans"):
        gaps.append(f"{ns['repo_scans']} repo taraması başarısız")
    if ns.get("host_collections"):
        gaps.append(f"{ns['host_collections']} sunucu toplaması başarısız")
    if ns.get("containers"):
        gaps.append(f"{ns['containers']} çalışan container değerlendirilemedi")
    if gaps:
        lines += ["", "Taranamadı (temiz sayılmaz): " + ", ".join(gaps)]
    if panel_url:
        lines += ["", f"Panel: {panel_url.rstrip('/')}/"]
    return {"subject": f"Günlük özet ({as_of.isoformat()})", "body": "\n".join(lines)}
