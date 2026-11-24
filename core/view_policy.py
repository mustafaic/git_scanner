"""R6 gorunum politikasi: HER SEY saklanir (silme/filtreleme depolamada yok);
yalnizca VARSAYILAN liste gorunumu daraltilir ve gizlenen bulgu sayisi
EKRANDA gosterilir, tek tiklayla (`?show=all`) acilir.

Varsayilan gorunum: CVSS >= 7  VEYA  KEV  VEYA  skorsuz (skor yok = inceleme
gerekir, asla gizlenmez)."""

from __future__ import annotations

from typing import Optional

from sqlalchemy import or_

from core.models import Finding, HostFinding, ImageFinding

DEFAULT_VIEW_MIN_CVSS = 7.0


def in_default_view(kev: bool, cvss_score: Optional[float]) -> bool:
    return bool(kev) or cvss_score is None or cvss_score >= DEFAULT_VIEW_MIN_CVSS


def image_default_view_clause():
    """Imaj bulgulari icin AYNI politika (CVSS >= 7 | KEV | skorsuz)."""
    return or_(
        ImageFinding.kev.is_(True),
        ImageFinding.severity_cvss_score.is_(None),
        ImageFinding.severity_cvss_score >= DEFAULT_VIEW_MIN_CVSS,
    )


def host_default_view_clause():
    """Host bulgulari icin AYNI politika (CVSS >= 7 | KEV | skorsuz)."""
    return or_(
        HostFinding.kev.is_(True),
        HostFinding.severity_cvss_score.is_(None),
        HostFinding.severity_cvss_score >= DEFAULT_VIEW_MIN_CVSS,
    )


def default_view_clause():
    return or_(
        Finding.kev.is_(True),
        Finding.severity_cvss_score.is_(None),
        Finding.severity_cvss_score >= DEFAULT_VIEW_MIN_CVSS,
    )
