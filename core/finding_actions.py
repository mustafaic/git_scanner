"""Bulgu durumunun ELLE degistirilmesi (master_prompt.md 4.3, v3 A4): repo, imaj ve sunucu bulgulari AYNI kural.

RESOLVED yalniz eslestirme motorunun karari: elle ayarlanamaz. FALSE_POSITIVE / NOT_AFFECTED / ACCEPTED_RISK
motorlar tarafindan DEGISTIRILMEZ (core/image_model.py yalniz acik durumdakileri kapatir)."""

from __future__ import annotations

import datetime as dt
from typing import Any, Optional, Type

MANUAL_ALLOWED_STATUSES = frozenset(
    {"OPEN", "IN_PROGRESS", "REOPENED", "FALSE_POSITIVE", "NOT_AFFECTED", "ACCEPTED_RISK"}
)
# Acik olmayan elle durumlar: gerekce ZORUNLU (denetim izi).
REASON_REQUIRED_STATUSES = frozenset({"FALSE_POSITIVE", "NOT_AFFECTED", "ACCEPTED_RISK"})
MAX_REASON = 500


class StatusError(ValueError):
    pass


def apply_manual_status(
    session: Any, finding: Any, event_model: Type[Any], new_status: str, actor: str, reason: str,
    require_reason: bool = True,
) -> tuple:
    """Donen: (eski durum, yeni durum, temizlenmis gerekce). Gecersiz istekte StatusError."""
    if new_status not in MANUAL_ALLOWED_STATUSES:
        raise StatusError("bu durum panelden elle ayarlanamaz")
    cleaned: Optional[str] = " ".join((reason or "").split())[:MAX_REASON] or None
    if require_reason and new_status in REASON_REQUIRED_STATUSES and cleaned is None:
        raise StatusError("bu durum için gerekçe zorunlu")
    old_status = finding.lifecycle_status
    finding.lifecycle_status = new_status
    finding.resolved_at, finding.resolved_reason = None, None
    finding.updated_at = dt.datetime.now(dt.timezone.utc)
    session.add(event_model(
        finding_id=finding.id, event_type="status_changed_manual", from_status=old_status, to_status=new_status,
        actor=actor[:100], reason=cleaned,
    ))
    return old_status, new_status, cleaned
