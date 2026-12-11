"""Repo tarama politikasi (2026-12-11): yeni commit'li repolar NE ZAMAN taranir.

Kural, repo nasil eklenmis olursa olsun (GitHub App, GitHub baglantisi, eski tekil token) AYNIDIR:
  * on_commit : yeni commit `repo_poll_interval_minutes` araliginda kontrol edilir, bulunan repo hemen taranir.
  * scheduled : kontrol `interval_hours` araliginda (istenirse belirli saatte) yapilir; o anda yeni commit'i olan
                repolar taranir. Arada gelen commit'ler tek taramada birlesir.
Elle "Simdi tara" ve yeni eklenen reponun ilk taramasi politikadan BAGIMSIZDIR (hemen).
Yeni yayimlanan aciklar icin kodun degismesi gerekmez: Hat B (tum repolari yeniden eslestirme) ayri periyotla calisir.

`app` (Tarama plani sayfasi) ve `orchestrator` (poll dongusu) ayni cozumlemeyi kullanir. Saf yardimcilar + tek okuma."""

from __future__ import annotations

import datetime as dt
from typing import Any, Dict, Optional

from core.settings_store import DEFAULT_REPO_SCAN_POLICY, REPO_SCAN_POLICY_KEY, get_setting

MODE_ON_COMMIT = "on_commit"
MODE_SCHEDULED = "scheduled"
MODES = (MODE_ON_COMMIT, MODE_SCHEDULED)
INTERVAL_CHOICES = (6, 12, 24, 48, 168)
INTERVAL_MIN, INTERVAL_MAX = 1, 336
# Belirli saat secildiyse esik 1 saat erken dolar, calisma o saatin icinde olur (gunluk ozetle ayni kural:
# aksi halde her tur birkac dakika kayar ve birkac gunde bir hedef saat kacip bir gun atlanirdi).
_HOUR_SLACK = dt.timedelta(hours=1)
# Heartbeat bileseni: zamanlanmis kontrolun son calistigi an (core.models.SystemHeartbeat).
SCHEDULED_CHECK_BEAT = "repo_scan_cycle"


def normalize_policy(raw: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    policy = {**DEFAULT_REPO_SCAN_POLICY, **(raw or {})}
    if policy.get("mode") not in MODES:
        policy["mode"] = DEFAULT_REPO_SCAN_POLICY["mode"]
    try:
        hours = float(policy.get("interval_hours"))
    except (TypeError, ValueError):
        hours = float(DEFAULT_REPO_SCAN_POLICY["interval_hours"])
    policy["interval_hours"] = min(max(hours, INTERVAL_MIN), INTERVAL_MAX)
    hour = policy.get("hour_utc")
    # Belirli saat yalniz gunde bir ya da daha seyrek kontrolde anlamli: 6 saatte bir + "saat 03" gunde bire
    # inerdi (kontrol yalniz o saatte yapilabilir).
    valid_hour = isinstance(hour, int) and not isinstance(hour, bool) and 0 <= hour <= 23
    policy["hour_utc"] = hour if valid_hour and policy["interval_hours"] >= 24 else None
    return policy


def effective_repo_scan_policy(session: Any) -> Dict[str, Any]:
    return normalize_policy(get_setting(session, REPO_SCAN_POLICY_KEY) if session is not None else None)


def scheduled_check_due(policy: Dict[str, Any], last_check: Optional[dt.datetime], now: dt.datetime) -> bool:
    """`scheduled` modunda degisim kontrolunun simdi yapilip yapilmayacagi. on_commit modunda her zaman True
    (o modda siklik poll araligidir)."""
    if policy["mode"] != MODE_SCHEDULED:
        return True
    hour = policy.get("hour_utc")
    if hour is not None and now.astimezone(dt.timezone.utc).hour != hour:
        return False
    if last_check is None:
        return True
    interval = dt.timedelta(hours=policy["interval_hours"])
    threshold = interval - _HOUR_SLACK if hour is not None and interval > _HOUR_SLACK else interval
    return now - last_check >= threshold


def next_scheduled_check(policy: Dict[str, Any], last_check: Optional[dt.datetime],
                         now: dt.datetime) -> Optional[dt.datetime]:
    """Tarama plani sayfasi icin TAHMIN: bir sonraki zamanlanmis kontrol (on_commit modunda None)."""
    if policy["mode"] != MODE_SCHEDULED:
        return None
    earliest = now if last_check is None else max(now, last_check + dt.timedelta(hours=policy["interval_hours"]))
    hour = policy.get("hour_utc")
    if hour is None:
        return earliest
    if last_check is not None:
        earliest = max(now, last_check + dt.timedelta(hours=policy["interval_hours"]) - _HOUR_SLACK)
    candidate = earliest.astimezone(dt.timezone.utc).replace(hour=hour, minute=0, second=0, microsecond=0)
    if candidate < earliest.replace(minute=0, second=0, microsecond=0):
        candidate += dt.timedelta(days=1)
    return candidate
