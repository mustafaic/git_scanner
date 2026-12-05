"""A10 Ayarlar (kismi -- master_prompt.md 6): SLA hedef sureleri + ic SMTP
bildirim kanali ac/kapat + alici listesi + Teams webhook bildirim kanali +
viewer'a hiz-limitli elle tetikleme izni. SADECE admin. CODEOWNERS otomatik
tespiti BURADA YOK (kapsam disi birakildi, bkz. docs/ASSUMPTIONS.md)."""

from __future__ import annotations

import datetime as dt
import logging
from typing import Optional
from urllib.parse import urlsplit

import httpx
from fastapi import APIRouter, Depends, Form
from sqlalchemy.orm import Session as DbSession
from starlette.requests import Request

from sqlalchemy import select

from app.i18n import N_, gettext as _
from app.auth_service import record_audit
from app.csrf import require_csrf
from app.deps import get_db, render_page, require_admin
from core.backup_crypto import InvalidToken, decrypt_bytes, encrypt_bytes, load_fernet_key
from core.config import load_settings
from core.digest import build_digest, digest_counts
from core.host_schedule import parse_window
from core.models import Host, User
from core.netbox_client import NetboxError, check_connection
from core.notifications import parse_domains, send_teams_message, split_recipients
from core.settings_store import (
    DEFAULT_DIGEST_SCHEDULE,
    DEFAULT_GITHUB,
    DEFAULT_HOST_SCHEDULE,
    DEFAULT_NETBOX,
    DEFAULT_NOTIFICATIONS,
    DEFAULT_SCAN_SCHEDULE,
    DEFAULT_TEAMS,
    DEFAULT_VIEWER_TRIGGER,
    DIGEST_SCHEDULE_KEY,
    GITHUB_KEY,
    HOST_SCHEDULE_KEY,
    NETBOX_KEY,
    NOTIFICATIONS_KEY,
    SCAN_SCHEDULE_KEY,
    SLA_DAYS_KEY,
    TEAMS_KEY,
    VIEWER_TRIGGER_KEY,
    get_setting,
    set_setting,
)
from core.sla import DEFAULT_SLA_DAYS, merged_sla_days

LOG = logging.getLogger(__name__)
router = APIRouter()

_settings = load_settings()

# docs/THREAT_MODEL.md madde 9/10: webhook URL'si admin panelden girilir
# (SSRF: sunucu bu URL'ye POST atar) -- sadece resmi MS Teams/Power Automate
# webhook host'larina izin vererek ele gecirilmis-olmayan bir admin'in
# yanlislikla/kötü niyetle sunucuyu ic aga yonlendirmesi engellenir.
# - .webhook.office.com: klasik Office 365 Connector (Incoming Webhook).
# - .logic.azure.com: klasik Azure Logic Apps HTTP trigger.
# - .environment.api.powerplatform.com: guncel Power Automate "Instant
#   cloud flow" HTTP tetikleyicisi (Microsoft'un Office 365 Connector'lari
#   kullanimdan kaldirmasinin yerine gecen format, bkz. Microsoft duyurusu).
_ALLOWED_WEBHOOK_HOST_SUFFIXES = (
    ".webhook.office.com",
    ".logic.azure.com",
    ".environment.api.powerplatform.com",
)


def _teams_fernet_key() -> Optional[bytes]:
    if not _settings.teams_encryption_key_path:
        return None
    try:
        return load_fernet_key(_settings.teams_encryption_key_path)
    except OSError:
        LOG.error("TEAMS_ENCRYPTION_KEY_PATH okunamadi: %s", _settings.teams_encryption_key_path)
        return None


def _encrypt_webhook_url(url: str) -> str:
    key = _teams_fernet_key()
    if key is None:
        raise RuntimeError("teams_encryption_key_path yapilandirilmamis")
    return encrypt_bytes(url.encode("utf-8"), key).decode("ascii")


def _decrypt_webhook_url(token: Optional[str]) -> Optional[str]:
    if not token:
        return None
    key = _teams_fernet_key()
    if key is None:
        return None
    try:
        return decrypt_bytes(token.encode("ascii"), key).decode("utf-8")
    except InvalidToken:
        LOG.error("Teams webhook URL'si cozulemedi (anahtar degismis olabilir)")
        return None


def _netbox_fernet_key() -> Optional[bytes]:
    if not _settings.netbox_encryption_key_path:
        return None
    try:
        return load_fernet_key(_settings.netbox_encryption_key_path)
    except OSError:
        LOG.error("NETBOX_ENCRYPTION_KEY_PATH okunamadi: %s", _settings.netbox_encryption_key_path)
        return None


def _encrypt_netbox_key(api_key: str) -> str:
    key = _netbox_fernet_key()
    if key is None:
        raise RuntimeError("netbox_encryption_key_path yapilandirilmamis")
    return encrypt_bytes(api_key.encode("utf-8"), key).decode("ascii")


def _decrypt_netbox_key(token: Optional[str]) -> Optional[str]:
    if not token:
        return None
    key = _netbox_fernet_key()
    if key is None:
        return None
    try:
        return decrypt_bytes(token.encode("ascii"), key).decode("utf-8")
    except InvalidToken:
        LOG.error("NetBox API key'i cozulemedi (anahtar degismis olabilir)")
        return None


def _validate_webhook_url(url: str) -> Optional[str]:
    """Gecersizse kullaniciya gosterilecek hata metnini, gecerliyse None doner."""
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        return "Webhook URL'si https:// ile baslamali."
    if not any(parts.hostname.endswith(suffix) for suffix in _ALLOWED_WEBHOOK_HOST_SUFFIXES):
        return "Webhook URL'si resmi bir Microsoft Teams/Power Automate adresi olmali (*.webhook.office.com veya *.logic.azure.com)."
    return None


def _digest_schedule(db: DbSession) -> dict:
    return {**DEFAULT_DIGEST_SCHEDULE, **(get_setting(db, DIGEST_SCHEDULE_KEY) or {})}


def _digest_preview(db: DbSession, digest_hours: float) -> dict:
    """Gunluk ozetin BUGUN gonderilseydi nasil gorunecegi (orchestrator ile ayni core/digest.py)."""
    since = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=digest_hours)
    counts = digest_counts(
        db, since, images=_settings.image_scan_enabled or _settings.host_image_scan_enabled,
        servers=_settings.host_scan_enabled)
    return build_digest(counts, panel_url=_settings.panel_base_url or None)


def _settings_context(db: DbSession) -> dict:
    teams = {**DEFAULT_TEAMS, **(get_setting(db, TEAMS_KEY) or {})}
    netbox = {**DEFAULT_NETBOX, **(get_setting(db, NETBOX_KEY) or {})}
    github = {**DEFAULT_GITHUB, **(get_setting(db, GITHUB_KEY) or {})}
    scan_schedule = {**DEFAULT_SCAN_SCHEDULE, **(get_setting(db, SCAN_SCHEDULE_KEY) or {})}
    digest_schedule = _digest_schedule(db)
    digest_hours = digest_schedule.get("interval_hours") or _settings.daily_jobs_interval_hours
    return {
        "sla_days": merged_sla_days(get_setting(db, SLA_DAYS_KEY)),
        "notifications": {**DEFAULT_NOTIFICATIONS, **(get_setting(db, NOTIFICATIONS_KEY) or {})},
        "viewer_trigger": {**DEFAULT_VIEWER_TRIGGER, **(get_setting(db, VIEWER_TRIGGER_KEY) or {})},
        "default_sla_days": DEFAULT_SLA_DAYS,
        "teams": {**teams, "webhook_configured": bool(teams.get("webhook_url_encrypted"))},
        "teams_crypto_ready": _settings.teams_encryption_key_path is not None,
        "mail_domains": parse_domains(_settings.smtp_allowed_recipient_domains),
        "digest_preview": _digest_preview(db, digest_hours),
        "digest_hours": digest_hours,
        "digest_schedule": digest_schedule,
        "host_schedule": {**DEFAULT_HOST_SCHEDULE, **(get_setting(db, HOST_SCHEDULE_KEY) or {})},
        "host_min_interval_default": _settings.host_min_collect_interval_hours,
        "netbox": {**netbox, "configured": bool(netbox.get("api_key_encrypted"))},
        "netbox_crypto_ready": _settings.netbox_encryption_key_path is not None,
        "github": github,
        "github_base_url_default": _settings.github_api_base_url,
        "github_app_configured": bool(
            _settings.github_app_id and _settings.github_app_installation_id and _settings.github_app_private_key_path),
        "scan_schedule": scan_schedule,
        "image_cycle_default": _settings.image_cycle_interval_hours,
        "advisory_db_sync_default": _settings.trivy_db_sync_interval_hours,
        "hosts": db.execute(select(Host).order_by(Host.environment.desc(), Host.hostname)).scalars().all(),
    }


@router.get("/settings")
def settings_page(request: Request, db: DbSession = Depends(get_db), user: User = Depends(require_admin)):
    return render_page(request, "settings.html", _settings_context(db), user=user)


@router.post("/settings/sla")
def update_sla(
    request: Request,
    kev: int = Form(...),
    cvss_9: int = Form(...),
    cvss_7: int = Form(...),
    cvss_4: int = Form(...),
    default: int = Form(...),
    db: DbSession = Depends(get_db),
    user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    values = {"kev": kev, "cvss_9": cvss_9, "cvss_7": cvss_7, "cvss_4": cvss_4, "default": default}
    for tier, days in values.items():
        if days <= 0:
            return render_page(
                request, "settings.html",
                {**_settings_context(db), "error": f"'{tier}' icin sure pozitif bir tam sayi olmali."},
                user=user, status_code=400,
            )
    set_setting(db, SLA_DAYS_KEY, values, updated_by_user_id=user.id)
    record_audit(db, user, "settings_sla_updated", "settings", SLA_DAYS_KEY, values)
    return render_page(
        request, "settings.html",
        {**_settings_context(db), "sla_days": merged_sla_days(values), "flash_ok": "SLA ayarlari kaydedildi."},
        user=user,
    )


@router.post("/settings/notifications")
def update_notifications(
    request: Request,
    email_enabled: bool = Form(False),
    recipients: str = Form(""),
    db: DbSession = Depends(get_db),
    user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    recipient_list = [r.strip() for r in recipients.replace("\n", ",").split(",") if r.strip()]
    domains = parse_domains(_settings.smtp_allowed_recipient_domains)
    if domains:
        rejected = split_recipients(recipient_list, domains)[1]
        if rejected:
            return render_page(
                request, "settings.html",
                {**_settings_context(db), "error": _("İzinli alan adı dışında ya da geçersiz alıcı: {rejected}. İzinli: {allowed}").format(
                    rejected=", ".join(rejected[:5]), allowed=", ".join(domains))},
                user=user, status_code=400,
            )
    value = {"email_enabled": email_enabled, "recipients": recipient_list}
    set_setting(db, NOTIFICATIONS_KEY, value, updated_by_user_id=user.id)
    record_audit(db, user, "settings_notifications_updated", "settings", NOTIFICATIONS_KEY, {"email_enabled": email_enabled, "recipient_count": len(recipient_list)})
    return render_page(
        request, "settings.html",
        {**_settings_context(db), "notifications": value, "flash_ok": "Bildirim ayarlari kaydedildi."},
        user=user,
    )


@router.post("/settings/viewer-trigger")
def update_viewer_trigger(
    request: Request,
    enabled: bool = Form(False),
    max_per_hour: int = Form(DEFAULT_VIEWER_TRIGGER["max_per_hour"]),
    db: DbSession = Depends(get_db),
    user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    if max_per_hour <= 0:
        return render_page(
            request, "settings.html",
            {**_settings_context(db), "error": "saatlik limit pozitif bir tam sayi olmali."},
            user=user, status_code=400,
        )
    value = {"enabled": enabled, "max_per_hour": max_per_hour}
    set_setting(db, VIEWER_TRIGGER_KEY, value, updated_by_user_id=user.id)
    record_audit(db, user, "settings_viewer_trigger_updated", "settings", VIEWER_TRIGGER_KEY, value)
    return render_page(
        request, "settings.html",
        {**_settings_context(db), "viewer_trigger": value, "flash_ok": _("Viewer tetikleme ayarı kaydedildi.")},
        user=user,
    )


@router.post("/settings/teams")
def update_teams(
    request: Request,
    enabled: bool = Form(False),
    webhook_url: str = Form(""),
    event_critical_sca: bool = Form(False),
    event_new_secret: bool = Form(False),
    event_daily_digest: bool = Form(False),
    event_critical_infra: bool = Form(False),
    event_host_key: bool = Form(False),
    db: DbSession = Depends(get_db),
    user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    existing = {**DEFAULT_TEAMS, **(get_setting(db, TEAMS_KEY) or {})}
    webhook_url = webhook_url.strip()
    webhook_url_encrypted = existing.get("webhook_url_encrypted")

    if webhook_url:
        error = _validate_webhook_url(webhook_url)
        if error is None and _settings.teams_encryption_key_path is None:
            error = "Sunucuda TEAMS_ENCRYPTION_KEY_PATH yapilandirilmamis -- RUNBOOK.md'ye bakin."
        if error:
            return render_page(
                request, "settings.html", {**_settings_context(db), "error": error}, user=user, status_code=400,
            )
        webhook_url_encrypted = _encrypt_webhook_url(webhook_url)

    events = {
        "critical_sca_finding": event_critical_sca,
        "new_secret_finding": event_new_secret,
        "daily_digest": event_daily_digest,
        "critical_infra_finding": event_critical_infra,
        "host_key_mismatch": event_host_key,
    }
    value = {"enabled": enabled, "webhook_url_encrypted": webhook_url_encrypted, "events": events}
    set_setting(db, TEAMS_KEY, value, updated_by_user_id=user.id)
    record_audit(
        db, user, "settings_teams_updated", "settings", TEAMS_KEY,
        {"enabled": enabled, "webhook_configured": bool(webhook_url_encrypted), "events": events},
    )
    return render_page(
        request, "settings.html",
        {**_settings_context(db), "flash_ok": _("Teams ayarları kaydedildi.")},
        user=user,
    )


@router.post("/settings/teams/test")
def test_teams(
    request: Request,
    db: DbSession = Depends(get_db),
    user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    teams = {**DEFAULT_TEAMS, **(get_setting(db, TEAMS_KEY) or {})}
    webhook_url = _decrypt_webhook_url(teams.get("webhook_url_encrypted"))
    if not webhook_url:
        return render_page(
            request, "settings.html",
            {**_settings_context(db), "error": "Once gecerli bir webhook URL'si kaydedin."},
            user=user, status_code=400,
        )
    try:
        send_teams_message(
            webhook_url, _("Scanner Panel bağlantı testi"),
            _("Bu mesajı görüyorsanız Teams entegrasyonu doğru çalışıyor."),
        )
    except httpx.HTTPError:
        LOG.exception("Teams test mesaji gonderilemedi")
        return render_page(
            request, "settings.html",
            {**_settings_context(db), "error": _("Teams'e test mesajı gönderilemedi (sunucu loglarına bakın).")},
            user=user, status_code=502,
        )
    record_audit(db, user, "settings_teams_test_sent", "settings", TEAMS_KEY, {})
    return render_page(
        request, "settings.html",
        {**_settings_context(db), "flash_ok": _("Test mesajı Teams'e gönderildi.")},
        user=user,
    )


@router.post("/settings/host-schedule")
def update_host_schedule(
    request: Request,
    min_interval_hours: str = Form(""),
    default_window: str = Form(""),
    db: DbSession = Depends(get_db),
    user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    min_interval_hours = min_interval_hours.strip()
    default_window = default_window.strip()
    value_hours: Optional[float] = None
    if min_interval_hours:
        try:
            value_hours = float(min_interval_hours)
        except ValueError:
            value_hours = None
        if value_hours is None or not (1 <= value_hours <= 336):
            return render_page(
                request, "settings.html",
                {**_settings_context(db), "error": _("Toplama sıklığı 1-336 saat arasında olmalı (boş = varsayılanı kullan).")},
                user=user, status_code=400,
            )
    if default_window and parse_window(default_window) is None:
        return render_page(
            request, "settings.html",
            {**_settings_context(db), "error": _("Varsayılan bakım penceresi 'SS:DD-SS:DD' (UTC) biçiminde olmalı, örn. 22:00-04:00.")},
            user=user, status_code=400,
        )
    value = {"min_interval_hours": value_hours, "default_window": default_window}
    set_setting(db, HOST_SCHEDULE_KEY, value, updated_by_user_id=user.id)
    record_audit(db, user, "settings_host_schedule_updated", "settings", HOST_SCHEDULE_KEY, value)
    return render_page(
        request, "settings.html",
        {**_settings_context(db), "flash_ok": _("Tarama zamanlaması kaydedildi.")},
        user=user,
    )


@router.post("/settings/netbox")
def update_netbox(
    request: Request,
    base_url: str = Form(""),
    api_key: str = Form(""),
    db: DbSession = Depends(get_db),
    user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    existing = {**DEFAULT_NETBOX, **(get_setting(db, NETBOX_KEY) or {})}
    base_url = base_url.strip().rstrip("/")
    api_key = api_key.strip()
    api_key_encrypted = existing.get("api_key_encrypted")
    if base_url:
        parts = urlsplit(base_url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            return render_page(
                request, "settings.html",
                {**_settings_context(db), "error": _("NetBox adresi geçerli bir URL olmalı (http(s)://...).")},
                user=user, status_code=400,
            )
    if api_key:
        if _settings.netbox_encryption_key_path is None:
            return render_page(
                request, "settings.html",
                {**_settings_context(db), "error": _("Sunucuda NETBOX_ENCRYPTION_KEY_PATH yapılandırılmamış -- RUNBOOK.md'ye bakın.")},
                user=user, status_code=400,
            )
        api_key_encrypted = _encrypt_netbox_key(api_key)
    value = {"base_url": base_url, "api_key_encrypted": api_key_encrypted}
    set_setting(db, NETBOX_KEY, value, updated_by_user_id=user.id)
    record_audit(db, user, "settings_netbox_updated", "settings", NETBOX_KEY, {"base_url": base_url, "configured": bool(api_key_encrypted)})
    return render_page(
        request, "settings.html",
        {**_settings_context(db), "flash_ok": _("NetBox ayarları kaydedildi.")},
        user=user,
    )


@router.post("/settings/netbox/test")
def test_netbox(
    request: Request, db: DbSession = Depends(get_db), user: User = Depends(require_admin), _csrf: None = Depends(require_csrf),
):
    netbox = {**DEFAULT_NETBOX, **(get_setting(db, NETBOX_KEY) or {})}
    api_key = _decrypt_netbox_key(netbox.get("api_key_encrypted"))
    if not netbox.get("base_url") or not api_key:
        return render_page(
            request, "settings.html",
            {**_settings_context(db), "error": _("Önce NetBox adresini ve API key'ini kaydedin.")},
            user=user, status_code=400,
        )
    try:
        check_connection(netbox["base_url"], api_key)
    except NetboxError:
        LOG.exception(_("NetBox bağlantı testi başarısız"))
        return render_page(
            request, "settings.html",
            {**_settings_context(db), "error": _("NetBox'a bağlanılamadı (sunucu loglarına bakın).")},
            user=user, status_code=502,
        )
    record_audit(db, user, "settings_netbox_test_ok", "settings", NETBOX_KEY, {})
    return render_page(
        request, "settings.html",
        {**_settings_context(db), "flash_ok": _("NetBox bağlantısı doğrulandı.")},
        user=user,
    )


@router.post("/settings/github")
def update_github(
    request: Request, api_base_url: str = Form(""), db: DbSession = Depends(get_db),
    user: User = Depends(require_admin), _csrf: None = Depends(require_csrf),
):
    """GitHub App icin API adresi (GHE kullanan sirketler icin -- ör. https://ghe.sirket.local/api/v3).
    Bos deger = env varsayilanina (core/config.py GITHUB_API_BASE_URL) don. Uygulamanin KIMLIGI
    (app id/installation id/private key) env'de kalir -- GHE'ye gecis icin onlarin da guncellenip
    orchestrator'in yeniden baslatilmasi gerekir, bu form sadece adresi degistirir."""
    api_base_url = api_base_url.strip().rstrip("/")
    if api_base_url:
        parts = urlsplit(api_base_url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            return render_page(
                request, "settings.html",
                {**_settings_context(db), "error": _("GitHub API adresi geçerli bir URL olmalı (https://host/api/v3 gibi).")},
                user=user, status_code=400,
            )
    value = {"api_base_url": api_base_url}
    set_setting(db, GITHUB_KEY, value, updated_by_user_id=user.id)
    record_audit(db, user, "settings_github_updated", "settings", GITHUB_KEY, value)
    return render_page(
        request, "settings.html",
        {**_settings_context(db), "flash_ok": "GitHub adresi kaydedildi."},
        user=user,
    )


def _parse_optional_hours(raw: str, min_value: float = 1, max_value: float = 336) -> tuple[Optional[float], bool]:
    """Bos deger -> (None, True) 'varsayilani kullan'. Gecersiz/araliksizi -> (None, False)."""
    raw = raw.strip()
    if not raw:
        return None, True
    try:
        value = float(raw)
    except ValueError:
        return None, False
    if not (min_value <= value <= max_value):
        return None, False
    return value, True


@router.post("/settings/scan-schedule")
def update_scan_schedule(
    request: Request, image_cycle_interval_hours: str = Form(""), advisory_db_sync_interval_hours: str = Form(""),
    db: DbSession = Depends(get_db), user: User = Depends(require_admin), _csrf: None = Depends(require_csrf),
):
    image_hours, image_ok = _parse_optional_hours(image_cycle_interval_hours)
    if not image_ok:
        return render_page(
            request, "settings.html",
            {**_settings_context(db), "error": _("İmaj tarama periyodu 1-336 saat arasında olmalı (boş = varsayılanı kullan).")},
            user=user, status_code=400,
        )
    advisory_hours, advisory_ok = _parse_optional_hours(advisory_db_sync_interval_hours)
    if not advisory_ok:
        return render_page(
            request, "settings.html",
            {**_settings_context(db), "error": _("CVE veritabanı senkron periyodu 1-336 saat arasında olmalı (boş = varsayılanı kullan).")},
            user=user, status_code=400,
        )
    value = {"image_cycle_interval_hours": image_hours, "advisory_db_sync_interval_hours": advisory_hours}
    set_setting(db, SCAN_SCHEDULE_KEY, value, updated_by_user_id=user.id)
    record_audit(db, user, "settings_scan_schedule_updated", "settings", SCAN_SCHEDULE_KEY, value)
    return render_page(
        request, "settings.html",
        {**_settings_context(db), "flash_ok": _("Tarama periyotları kaydedildi.")},
        user=user,
    )


@router.post("/settings/digest-schedule")
def update_digest_schedule(
    request: Request, interval_hours: str = Form(""), send_hour_utc: str = Form(""),
    db: DbSession = Depends(get_db), user: User = Depends(require_admin), _csrf: None = Depends(require_csrf),
):
    hours, hours_ok = _parse_optional_hours(interval_hours, min_value=1, max_value=168)
    if not hours_ok:
        return render_page(
            request, "settings.html",
            {**_settings_context(db), "error": _("Özet periyodu 1-168 saat arasında olmalı (boş = varsayılanı kullan).")},
            user=user, status_code=400,
        )
    send_hour_utc = send_hour_utc.strip()
    hour_value: Optional[int] = None
    if send_hour_utc:
        try:
            hour_value = int(send_hour_utc)
        except ValueError:
            hour_value = -1
        if not (0 <= hour_value <= 23):
            return render_page(
                request, "settings.html",
                {**_settings_context(db), "error": _("Gönderim saati 0-23 arasında olmalı (UTC, boş = eşik dolar dolmaz gönder).")},
                user=user, status_code=400,
            )
    value = {"interval_hours": hours, "send_hour_utc": hour_value}
    set_setting(db, DIGEST_SCHEDULE_KEY, value, updated_by_user_id=user.id)
    record_audit(db, user, "settings_digest_schedule_updated", "settings", DIGEST_SCHEDULE_KEY, value)
    return render_page(
        request, "settings.html",
        {**_settings_context(db), "flash_ok": _("Günlük özet zamanlaması kaydedildi.")},
        user=user,
    )
    record_audit(db, user, "settings_netbox_test", "settings", NETBOX_KEY, {})
    return render_page(
        request, "settings.html",
        {**_settings_context(db), "flash_ok": _("NetBox bağlantısı başarılı.")},
        user=user,
    )
