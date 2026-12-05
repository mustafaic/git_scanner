"""Saat girisi/gosterimi: kullanici saatleri panelin gosterim diliminde (DISPLAY_TIMEZONE, varsayilan
Europe/Istanbul) girer ve gorur; DB ve orchestrator/executor UTC gormeye DEVAM eder (2026-12-06 kullanici
karari). Donusum gosterim diliminin GUNCEL ofsetiyle yapilir -- yaz saati uygulayan bir dilim secilirse
kayitli pencere/saat yaz-kis gecisinde 1 saat kayabilir (Europe/Istanbul'da yaz saati yok)."""

from __future__ import annotations

import datetime as dt
from typing import Optional

from core.host_schedule import parse_window

_DAY = 24 * 60


def _offset_minutes(tz: dt.tzinfo, now: Optional[dt.datetime] = None) -> int:
    now = now or dt.datetime.now(dt.timezone.utc)
    offset = now.astimezone(tz).utcoffset() or dt.timedelta(0)
    return int(offset.total_seconds() // 60)


def _display_tz() -> dt.tzinfo:
    from app.deps import _display_tz as display_tz  # deps -> time_display dongusel import'u onlenir

    return display_tz()


def _fmt(minutes: int) -> str:
    minutes %= _DAY
    return f"{minutes // 60:02d}:{minutes % 60:02d}"


def shift_window(value: str, minutes: int) -> Optional[str]:
    parsed = parse_window(value)
    if parsed is None:
        return None
    start, end = parsed
    return f"{_fmt(start + minutes)}-{_fmt(end + minutes)}"


def local_window_to_utc(value: str, tz: Optional[dt.tzinfo] = None) -> Optional[str]:
    """'HH:MM-HH:MM' yerel -> UTC. Bos -> ''. Gecersiz -> None (cagiran dogrulama hatasi gosterir)."""
    value = (value or "").strip()
    if not value:
        return ""
    return shift_window(value, -_offset_minutes(tz or _display_tz()))


def utc_window_to_local(value: Optional[str], tz: Optional[dt.tzinfo] = None) -> str:
    """Kayitli UTC pencere -> yerel. Bozuk kayit oldugu gibi gosterilir (gizlenmez)."""
    if not value:
        return ""
    return shift_window(value, _offset_minutes(tz or _display_tz())) or value


def local_hour_to_utc(hour: int, tz: Optional[dt.tzinfo] = None) -> int:
    """Tam saat. Yarim saatlik ofsetli dilimlerde (ör. +05:30) asagi yuvarlanir."""
    return ((hour * 60 - _offset_minutes(tz or _display_tz())) // 60) % 24


def utc_hour_to_local(hour: int, tz: Optional[dt.tzinfo] = None) -> int:
    return ((hour * 60 + _offset_minutes(tz or _display_tz())) // 60) % 24
