"""Panelde saat gosterimi: DB UTC (timestamptz) saklar, `ts` filtresi DISPLAY_TIMEZONE'a cevirir
(varsayilan Europe/Istanbul, UTC+3). Tam deger ofsetiyle title'da kalir."""

import datetime as dt

from app import deps


def test_utc_value_is_shown_in_display_timezone():
    deps._DISPLAY_TZ = None  # varsayilan ayardan yeniden yuklensin
    html = str(deps.timestamp(dt.datetime(2026, 12, 5, 23, 8, 45, tzinfo=dt.timezone.utc)))
    assert ">2026-12-06 02:08:45<" in html and 'title="2026-12-06T02:08:45+03:00"' in html


def test_naive_value_is_treated_as_utc():
    deps._DISPLAY_TZ = None
    assert ">2026-01-01 03:00:00<" in str(deps.timestamp(dt.datetime(2026, 1, 1, 0, 0, 0)))


def test_invalid_timezone_falls_back_to_utc(monkeypatch):
    monkeypatch.setattr(deps._settings, "display_timezone", "Not/AZone")
    deps._DISPLAY_TZ = None
    try:
        assert ">2026-12-05 23:08:45<" in str(deps.timestamp(dt.datetime(2026, 12, 5, 23, 8, 45, tzinfo=dt.timezone.utc)))
    finally:
        deps._DISPLAY_TZ = None


def test_dates_and_empty_values_are_unchanged():
    assert ">2026-12-05<" in str(deps.timestamp(dt.date(2026, 12, 5)))
    assert "-" in str(deps.timestamp(None))
