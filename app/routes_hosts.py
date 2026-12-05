"""V3-3 S1/S7: Sunucular (host OS CVE) -- liste, ekleme/devre disi/silme/"simdi tara" (SADECE admin, CSRF,
audit), kill-switch ve host bulgulari. SSH ozel anahtari panelde ASLA yok: `credential_ref` yalniz executor
anahtar dizinindeki dosya adidir. Host/paket/maintainer metinleri GUVENILMEYEN: Jinja autoescape."""

from __future__ import annotations

import datetime as dt
import logging
from typing import Dict, List

from fastapi import APIRouter, Depends, Form, HTTPException
from fastapi.responses import RedirectResponse
from sqlalchemy import String, cast, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as DbSession
from starlette.requests import Request

from app.auth_service import record_audit
from app.csrf import require_csrf
from app.deps import get_db, render_page, require_admin, require_user
from app.finding_export import HOST_FIELDS, host_rows
from app.list_sort import resolve_sort
from app.routes_export import csv_response, json_response
from app.infra_queries import container_assessments, open_counts_by_digest
from core.config import load_settings
from core.eol import eol_status
from core.finding_actions import MANUAL_ALLOWED_STATUSES, StatusError, apply_manual_status
from core.host_collector import CURRENT_COLLECTOR_VERSION
from core.host_schedule import limit_remaining
from core.host_validation import ENVIRONMENTS, validate_host_input
from core.image_model import resolve_for_removed_host
from core.image_usage import digests_in_use
from core.netbox_client import NetboxError, load_credentials as netbox_credentials, search_servers
from core.rhel_gate import rhel_blocked, rhel_unverified
from core.models import (
    CollectionJob, Host, HostFinding, HostFindingEvent, HostScan, ImageInstance, RawCollection, User,
)
from core.settings_store import DEFAULT_HOST_SCHEDULE, HOST_KILL_SWITCH_KEY, HOST_SCHEDULE_KEY, get_setting, set_setting
from core.view_policy import host_default_view_clause

LOG = logging.getLogger(__name__)
router = APIRouter()
_settings = load_settings()
FINDINGS_PAGE_SIZE = 100


def _search_clause(model, term: str):
    """Paket adi / CVE kimligi / takma ad uzerinde serbest metin arama (bkz.
    app/routes_blast_radius.py ile ayni ILIKE deseni) -- uzun, sayfalamasiz
    bulgu listelerinde tek filtre secenegi bir durum acilir kutusuydu."""
    like = f"%{term}%"
    return model.package_name.ilike(like) | model.canonical_vulnerability_id.ilike(like) | cast(model.aliases, String).ilike(like)


# severity_badge (app/deps.py) ile AYNI esikler -- filtre secenekleri rozetlerle tutarli olsun.
_SEV_RANGES = {"critical": (9.0, None), "high": (7.0, 9.0), "medium": (4.0, 7.0), "low": (None, 4.0)}


def _sev_clause(model, sev: str):
    lo, hi = _SEV_RANGES[sev]
    clause = model.severity_cvss_score.is_not(None)
    if lo is not None:
        clause = clause & (model.severity_cvss_score >= lo)
    if hi is not None:
        clause = clause & (model.severity_cvss_score < hi)
    return clause


OPEN = ("OPEN", "IN_PROGRESS", "REOPENED")
_NOTICES = {
    "queued": "Toplama isteği kaydedildi: sıradaki döngüde (bakım penceresi ve kill-switch kurallarıyla) çalışır.",
    "limit": "Günlük toplama limiti dolu: bu sunucuda toplayıcı yakın zamanda çalıştı, istek kaydedilmedi.",
    "accepted": "Envanter taban olarak kabul edildi (audit'lendi).",
}

_ERROR_LABELS = {
    "hostname": "Sunucu adı geçersiz.", "ip": "IP adresi geçersiz.", "ssh_port": "SSH portu 1-65535 olmalı.",
    "ssh_user": "SSH kullanıcısı geçersiz (küçük harf/rakam/_/-; root yasak).",
    "environment": "Ortam prod veya nonprod olmalı.",
    "credential_ref": "Anahtar referansı ortamla başlamalı: 'prod-…' (prod) veya 'nonprod-…' (nonprod).",
    "host_key_format": "Host anahtarı biçimi geçersiz (örn. 'ssh-ed25519 AAAA…').",
    "host_key_base64": "Host anahtarı bozuk (base64).", "host_key_short": "Host anahtarı çok kısa.",
    "host_key_type_mismatch": "Anahtar türü ile içeriği uyuşmuyor.",
    "host_key_fingerprint_mismatch": "Yapıştırılan host anahtarının parmak izi, girdiğiniz beklenen parmak iziyle UYUŞMUYOR.",
    "host_key_confirm": "Host anahtarı değişiyor: sunucu konsolundan alınan beklenen parmak izini girmek ZORUNLU.",
    "scan_frequency": "Tarama sıklığı 1-336 saat olmalı.",
    "maintenance_window": "Bakım penceresi 'SS:DD-SS:DD' (UTC) biçiminde olmalı, örn. 22:00-04:00.",
}


def kill_switch_state(db: DbSession) -> dict:
    return get_setting(db, HOST_KILL_SWITCH_KEY, default={}) or {}


@router.get("/infra/servers")
def servers(request: Request, db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    hosts = db.execute(select(Host).order_by(Host.environment.desc(), Host.hostname)).scalars().all()
    counts: Dict[int, Dict[str, int]] = {}
    for hid, total, patch, kev in db.execute(
        select(HostFinding.host_id, func.count(), func.count().filter(HostFinding.fix_status == "PATCH_AVAILABLE"),
               func.count().filter(HostFinding.kev.is_(True))).where(HostFinding.lifecycle_status.in_(OPEN)).group_by(HostFinding.host_id)
    ).all():
        counts[hid] = {"open": total, "patch": patch, "kev": kev}
    latest = {}
    for h in hosts:
        latest[h.id] = db.execute(
            select(HostScan).where(HostScan.host_id == h.id, HostScan.status != "collect_failed").order_by(HostScan.id.desc()).limit(1)
        ).scalar_one_or_none()
    return render_page(
        request, "infra_servers.html",
        {"hosts": hosts, "counts": counts, "latest": latest, "kill": kill_switch_state(db),
         "dry": _settings.host_dry_inventory, "enabled": _settings.host_scan_enabled,
         "eol": {h.id: eol_status(h.os_id, h.os_version_id)[0] for h in hosts if h.os_id}},
        user=user,
    )


@router.get("/infra/servers/new")
def server_new_form(
    request: Request, hostname: str = "", ip: str = "", db: DbSession = Depends(get_db), user: User = Depends(require_admin),
):
    # NetBox secici "bu bilgilerle doldur" linkinden donuste ad/IP onceden
    # doldurulur (bkz. /infra/servers/new/netbox) -- NetBox SSH bilgisi tutmadigi
    # icin form tam otomatik gonderilmez, admin diger alanlari elle tamamlar.
    form = {k: v for k, v in (("hostname", hostname), ("ip", ip)) if v}
    netbox_available = netbox_credentials(db, _settings) is not None
    return render_page(
        request, "infra_server_form.html",
        {"errors": [], "form": form, "environments": ENVIRONMENTS, "netbox_available": netbox_available},
        user=user,
    )


@router.get("/infra/servers/new/netbox")
def server_new_netbox(
    request: Request, q: str = "", db: DbSession = Depends(get_db), user: User = Depends(require_admin),
):
    creds = netbox_credentials(db, _settings)
    error = None
    devices: List[dict] = []
    warnings: List[str] = []
    if creds is None:
        error = "NetBox yapılandırılmamış ya da API key çözülemiyor -- bkz. Ayarlar."
    else:
        base_url, api_key = creds
        try:
            devices, warnings = search_servers(base_url, api_key, q=q)
        except NetboxError as exc:
            LOG.warning("NetBox sunucu listesi alinamadi: %s", exc)
            error = "NetBox'a bağlanılamadı (sunucu loglarına bakın)."
        if warnings:
            LOG.warning("NetBox sunucu listesi eksik: %s", "; ".join(warnings))
    return render_page(
        request, "infra_server_netbox_picker.html",
        {"devices": devices, "q": q, "error": error, "warnings": warnings},
        user=user,
    )


@router.post("/infra/servers")
def server_create(
    request: Request, hostname: str = Form(""), ip: str = Form(""), ssh_port: str = Form("22"), ssh_user: str = Form(""),
    credential_ref: str = Form(""), host_key: str = Form(""), expected_fingerprint: str = Form(""), environment: str = Form(""),
    owner: str = Form(""), scan_frequency_hours: str = Form(""), maintenance_window: str = Form(""),
    db: DbSession = Depends(get_db), user: User = Depends(require_admin), _csrf: None = Depends(require_csrf),
):
    inp, errors = validate_host_input(hostname, ip, ssh_port, ssh_user, credential_ref, host_key, environment, owner,
                                      scan_frequency_hours, expected_fingerprint, maintenance_window)
    form = {"hostname": hostname, "ip": ip, "ssh_port": ssh_port, "ssh_user": ssh_user, "credential_ref": credential_ref,
            "host_key": host_key, "expected_fingerprint": expected_fingerprint, "environment": environment, "owner": owner,
            "scan_frequency_hours": scan_frequency_hours, "maintenance_window": maintenance_window}
    if inp is None:
        return render_page(request, "infra_server_form.html",
                           {"errors": [_ERROR_LABELS.get(e, e) for e in errors], "form": form, "environments": ENVIRONMENTS},
                           user=user, status_code=400)
    host = Host(hostname=inp.hostname, ip=inp.ip, ssh_port=inp.ssh_port, ssh_user=inp.ssh_user, credential_ref=inp.credential_ref,
                host_key=inp.host_key, host_key_fingerprint=inp.host_key_fingerprint, environment=inp.environment, owner=inp.owner,
                scan_frequency_hours=inp.scan_frequency_hours, maintenance_window=inp.maintenance_window)
    db.add(host)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        return render_page(request, "infra_server_form.html",
                           {"errors": ["Bu sunucu adı zaten kayıtlı."], "form": form, "environments": ENVIRONMENTS}, user=user, status_code=400)
    record_audit(db, user, "host_created", "host", str(host.id),
                 {"hostname": host.hostname, "ip": host.ip, "environment": host.environment, "credential_ref": host.credential_ref,
                  "host_key_fingerprint": host.host_key_fingerprint})
    return RedirectResponse(f"/infra/servers/{host.id}", status_code=303)


def _cancel_pending_jobs(db: DbSession, host_id: int, reason: str) -> None:
    for job in db.execute(select(CollectionJob).where(CollectionJob.host_id == host_id, CollectionJob.status == "pending")).scalars():
        job.status, job.error, job.finished_at = "cancelled", reason, dt.datetime.now(dt.timezone.utc)


def _host_or_404(db: DbSession, host_id: int) -> Host:
    host = db.get(Host, host_id)
    if host is None:
        raise HTTPException(status_code=404, detail="sunucu bulunamadi")
    return host


_DETAIL_SORT_COLUMNS = {
    "package": HostFinding.package_name, "cve": HostFinding.canonical_vulnerability_id,
    "severity": HostFinding.severity_cvss_score,
}


@router.get("/infra/servers/{host_id}")
def server_detail(
    request: Request, host_id: int, show: str = "", notice: str = "", q: str = "", page: int = 1,
    sev: str = "", sort: str = "", dir: str = "desc",
    db: DbSession = Depends(get_db), user: User = Depends(require_user),
):
    page = max(page, 1)
    host = _host_or_404(db, host_id)
    scans = db.execute(select(HostScan).where(HostScan.host_id == host_id).order_by(HostScan.id.desc()).limit(15)).scalars().all()
    latest = next((s for s in scans if s.status in ("success", "partial", "inventory")), None)
    containers = container_assessments(db, _settings.host_image_scan_enabled, host_id)[:500]
    eol_state, eol_date = eol_status(host.os_id, host.os_version_id) if host.os_id else (None, None)
    base = select(HostFinding).where(HostFinding.host_id == host_id, HostFinding.lifecycle_status.in_(OPEN))
    q = q.strip()
    show_all = show == "all"
    sev = sev if sev in _SEV_RANGES else ""
    hidden = 0
    if not show_all and not q and not sev:
        hidden = db.execute(select(func.count()).select_from(base.where(~host_default_view_clause()).subquery())).scalar_one()
        base = base.where(host_default_view_clause())
    if q:
        base = base.where(_search_clause(HostFinding, q))
    if sev:
        base = base.where(_sev_clause(HostFinding, sev))
    total = db.execute(select(func.count()).select_from(base.subquery())).scalar_one()
    sort, dir, order_expr = resolve_sort(_DETAIL_SORT_COLUMNS, sort, dir)
    order_by = (order_expr, HostFinding.id) if order_expr is not None else (
        HostFinding.kev.desc(), HostFinding.severity_cvss_score.desc().nullslast(), HostFinding.canonical_vulnerability_id)
    findings = db.execute(
        base.order_by(*order_by).offset((page - 1) * FINDINGS_PAGE_SIZE).limit(FINDINGS_PAGE_SIZE)
    ).scalars().all()
    # sort_qs: siralama HARIC mevcut filtreler -- sort_th linkleri kendi sort/dir'ini
    # ekler, extra_qs'teki eski sort/dir'le CAKISMAMALI (ikisi birden eklenirse ilk
    # gorulen deger kazanir ve tiklama hicbir sey degistirmezdi).
    sort_qs = "&".join(p for p in (f"q={q}" if q else "", "show=all" if show_all else "", f"sev={sev}" if sev else "") if p)
    extra_qs = sort_qs + (("&" if sort_qs else "") + f"sort={sort}&dir={dir}" if sort else "")
    return render_page(
        request, "infra_server_detail.html",
        {"host": host, "scans": scans, "latest": latest, "findings": findings, "show_all": show_all, "hidden_count": hidden,
         "q": q, "page": page, "page_size": FINDINGS_PAGE_SIZE, "total": total, "extra_qs": extra_qs, "sort_qs": sort_qs,
         "sev": sev, "sort": sort, "dir": dir,
         "kill": kill_switch_state(db), "containers": containers, "eol_state": eol_state, "eol_date": eol_date,
         "image_counts": open_counts_by_digest(db) if containers else {},
         "rhel_blocked": rhel_blocked(host.os_id, host.environment, _settings.rhel_validated),
         "rhel_unverified": rhel_unverified(host.os_id, _settings.rhel_validated),
         "rhel_validated": _settings.rhel_validated,
         "dry": _settings.host_dry_inventory, "current_collector": CURRENT_COLLECTOR_VERSION,
         "flash_ok": _NOTICES.get(notice) if notice != "limit" else None,
         "flash_error": _NOTICES["limit"] if notice == "limit" else None},
        user=user,
    )


_IDENTITY_FIELDS = ("ip", "ssh_port", "ssh_user", "host_key_fingerprint")
_EDITABLE = ("hostname", "ip", "ssh_port", "ssh_user", "credential_ref", "host_key", "host_key_fingerprint",
             "environment", "owner", "scan_frequency_hours", "maintenance_window")


def _edit_page(request: Request, host: Host, form: dict, errors: list, user: User, status_code: int = 200):
    return render_page(
        request, "infra_server_form.html",
        {"errors": errors, "form": form, "environments": ENVIRONMENTS, "edit_host": host},
        user=user, status_code=status_code)


@router.get("/infra/servers/{host_id}/edit")
def server_edit_form(request: Request, host_id: int, db: DbSession = Depends(get_db), user: User = Depends(require_admin)):
    host = _host_or_404(db, host_id)
    form = {name: ("" if getattr(host, name) is None else str(getattr(host, name))) for name in _EDITABLE}
    return _edit_page(request, host, form, [], user)


@router.post("/infra/servers/{host_id}/edit")
def server_edit(
    request: Request, host_id: int, hostname: str = Form(""), ip: str = Form(""), ssh_port: str = Form("22"),
    ssh_user: str = Form(""), credential_ref: str = Form(""), host_key: str = Form(""),
    expected_fingerprint: str = Form(""), environment: str = Form(""), owner: str = Form(""),
    scan_frequency_hours: str = Form(""), maintenance_window: str = Form(""),
    db: DbSession = Depends(get_db), user: User = Depends(require_admin), _csrf: None = Depends(require_csrf),
):
    """Kayit duzenlenir (bulgu ve tarama gecmisi korunur). Pinli host anahtari degisiyorsa beklenen parmak
    izi ZORUNLU: pinli anahtari degistirmek araya girmenin (MITM) yoludur (S7)."""
    host = _host_or_404(db, host_id)
    inp, errors = validate_host_input(hostname, ip, ssh_port, ssh_user, credential_ref, host_key, environment, owner,
                                      scan_frequency_hours, expected_fingerprint, maintenance_window)
    form = {"hostname": hostname, "ip": ip, "ssh_port": ssh_port, "ssh_user": ssh_user, "credential_ref": credential_ref,
            "host_key": host_key, "expected_fingerprint": expected_fingerprint, "environment": environment, "owner": owner,
            "scan_frequency_hours": scan_frequency_hours, "maintenance_window": maintenance_window}
    if inp is not None and inp.host_key_fingerprint != host.host_key_fingerprint and not expected_fingerprint.strip():
        inp, errors = None, ["host_key_confirm"]
    if inp is None:
        return _edit_page(request, host, form, [_ERROR_LABELS.get(e, e) for e in errors], user, 400)
    changes = {
        name: [getattr(host, name), getattr(inp, name)] for name in _EDITABLE
        if name != "host_key" and getattr(host, name) != getattr(inp, name)
    }
    if not changes:
        return RedirectResponse(f"/infra/servers/{host_id}", status_code=303)
    try:
        with db.begin_nested():
            for name in _EDITABLE:
                setattr(host, name, getattr(inp, name))
            db.flush()
    except IntegrityError:
        db.refresh(host)
        return _edit_page(request, host, form, ["Bu sunucu adı zaten kayıtlı."], user, 400)
    if any(name in changes for name in (*_IDENTITY_FIELDS, "credential_ref", "environment")):
        _cancel_pending_jobs(db, host.id, "host_edited")  # eski baglanti bilgisiyle is calismasin
        host.last_collect_error = None
    record_audit(db, user, "host_updated", "host", str(host.id), {"hostname": host.hostname, "changes": changes})
    return RedirectResponse(f"/infra/servers/{host_id}", status_code=303)


@router.post("/infra/servers/{host_id}/toggle")
def server_toggle(host_id: int, db: DbSession = Depends(get_db), user: User = Depends(require_admin), _csrf: None = Depends(require_csrf)):
    host = _host_or_404(db, host_id)
    host.enabled = not host.enabled
    if not host.enabled:
        _cancel_pending_jobs(db, host.id, "host_disabled")
    record_audit(db, user, "host_enabled_changed", "host", str(host.id), {"hostname": host.hostname, "enabled": host.enabled})
    return RedirectResponse(f"/infra/servers/{host_id}", status_code=303)


@router.post("/infra/servers/{host_id}/scan-now")
def server_scan_now(host_id: int, db: DbSession = Depends(get_db), user: User = Depends(require_admin), _csrf: None = Depends(require_csrf)):
    host = _host_or_404(db, host_id)
    now = dt.datetime.now(dt.timezone.utc)
    schedule = {**DEFAULT_HOST_SCHEDULE, **(get_setting(db, HOST_SCHEDULE_KEY) or {})}
    min_interval_hours = schedule.get("min_interval_hours") or _settings.host_min_collect_interval_hours
    limited = limit_remaining(host.last_executed_at, min_interval_hours, now) > dt.timedelta(0)
    if not limited:
        host.collect_requested_at = now  # orchestrator zamanlar (pencere/kill-switch kurallari gecerli)
    record_audit(db, user, "host_scan_requested", "host", str(host.id), {"hostname": host.hostname, "limited": limited})
    return RedirectResponse(f"/infra/servers/{host_id}?notice={'limit' if limited else 'queued'}", status_code=303)


@router.post("/infra/servers/{host_id}/accept-inventory")
def server_accept_inventory(
    host_id: int, scan_id: int = Form(...), db: DbSession = Depends(get_db), user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """S6: sanity gate'e takilan MESRU degisikligi (buyuk temizlik, OS degisimi) admin taban olarak kabul eder.
    Yalniz EN SON envanter kabul edilebilir (eski bir supheli tarama geri getirilemez)."""
    host = _host_or_404(db, host_id)
    latest = db.execute(
        select(HostScan).where(HostScan.host_id == host_id, HostScan.status.in_(["success", "partial", "inventory"]))
        .order_by(HostScan.id.desc()).limit(1)
    ).scalar_one_or_none()
    if latest is None or latest.id != scan_id or not latest.gate_reason:
        raise HTTPException(status_code=409, detail="yalniz gate'e takilan EN SON envanter kabul edilebilir")
    reason = latest.gate_reason
    latest.gate_reason = None
    latest.details = {**(latest.details or {}), "partial_reasons": [], "accepted_gate_reason": reason, "accepted_by": user.username}
    if latest.status == "partial" and latest.last_matched_at is None:
        latest.status = "inventory"
    latest.last_matched_at = None  # tarama modunda siradaki dongude yeniden eslestirilir
    host.last_collect_error = None
    record_audit(db, user, "host_inventory_accepted", "host", str(host.id),
                 {"hostname": host.hostname, "scan_id": scan_id, "gate_reason": reason, "package_count": latest.package_count})
    return RedirectResponse(f"/infra/servers/{host_id}?notice=accepted", status_code=303)


@router.post("/infra/servers/{host_id}/delete")
def server_delete(host_id: int, db: DbSession = Depends(get_db), user: User = Depends(require_admin), _csrf: None = Depends(require_csrf)):
    host = _host_or_404(db, host_id)
    detail = {"hostname": host.hostname, "ip": host.ip}
    scan_ids = db.execute(select(HostScan.id).where(HostScan.host_id == host_id)).scalars().all()
    finding_ids = db.execute(select(HostFinding.id).where(HostFinding.host_id == host_id)).scalars().all()
    if finding_ids:
        db.query(HostFindingEvent).filter(HostFindingEvent.finding_id.in_(finding_ids)).delete(synchronize_session=False)
        db.query(HostFinding).filter(HostFinding.host_id == host_id).delete(synchronize_session=False)
    if scan_ids:
        db.query(HostScan).filter(HostScan.host_id == host_id).delete(synchronize_session=False)
    job_ids = db.execute(select(CollectionJob.id).where(CollectionJob.host_id == host_id)).scalars().all()
    if job_ids:
        db.query(RawCollection).filter(RawCollection.job_id.in_(job_ids)).delete(synchronize_session=False)
        db.query(CollectionJob).filter(CollectionJob.host_id == host_id).delete(synchronize_session=False)
    used = db.execute(
        select(ImageInstance.platform_digest, ImageInstance.held_digest).where(ImageInstance.host_id == host_id)
    ).all()
    db.query(ImageInstance).filter(ImageInstance.host_id == host_id).delete(synchronize_session=False)
    db.flush()
    orphaned = {d for row in used for d in row if d} - digests_in_use(db)
    detail["image_findings_closed"] = resolve_for_removed_host(db, orphaned)
    db.delete(host)
    record_audit(db, user, "host_deleted", "host", str(host_id), detail)
    return RedirectResponse("/infra/servers", status_code=303)


@router.post("/infra/servers/kill-switch")
def kill_switch(
    stopped: str = Form(""), db: DbSession = Depends(get_db), user: User = Depends(require_admin), _csrf: None = Depends(require_csrf)
):
    """S7: TUM sunucu SSH taramalarini durdur/surdur. Executor her dongude ve her baglantidan once okur."""
    on = stopped == "1"
    set_setting(db, HOST_KILL_SWITCH_KEY, {"stopped": on, "by": user.username, "at": dt.datetime.now(dt.timezone.utc).isoformat()}, user.id)
    record_audit(db, user, "host_kill_switch", "setting", HOST_KILL_SWITCH_KEY, {"stopped": on})
    return RedirectResponse("/infra/servers", status_code=303)


# --- host bulgulari ---------------------------------------------------------------------------


_LIST_SORT_COLUMNS = {
    "package": HostFinding.package_name, "cve": HostFinding.canonical_vulnerability_id,
    "severity": HostFinding.severity_cvss_score, "status": HostFinding.lifecycle_status,
}


@router.get("/infra/host-findings")
def host_findings(
    request: Request, status: str = "", show: str = "", q: str = "", page: int = 1,
    sev: str = "", sort: str = "", dir: str = "desc",
    db: DbSession = Depends(get_db), user: User = Depends(require_user),
):
    page = max(page, 1)
    statuses = ["OPEN", "IN_PROGRESS", "REOPENED", "RESOLVED", "FALSE_POSITIVE", "NOT_AFFECTED", "ACCEPTED_RISK"]
    query = select(HostFinding)
    if status in statuses:
        query = query.where(HostFinding.lifecycle_status == status)
    else:
        status = ""
        query = query.where(HostFinding.lifecycle_status.in_(OPEN))
    q = q.strip()
    show_all = show == "all"
    sev = sev if sev in _SEV_RANGES else ""
    hidden = 0
    # Bir arama terimi ya da onem derecesi filtresi girilmisse varsayilan CVSS/KEV
    # filtresi ATLANIR: kullanici zaten belirli bir paket/CVE/seviye ariyor, dusuk
    # siddetli oldugu icin sessizce "sonuc yok" gostermek (bildirilen hata -- jq
    # CVSS 5.5, arama 0 sonuc donduruyordu) aramayi guvenilmez kilardi.
    if not show_all and not q and not sev:
        hidden = db.execute(select(func.count()).select_from(query.where(~host_default_view_clause()).subquery())).scalar_one()
        query = query.where(host_default_view_clause())
    if q:
        query = query.where(_search_clause(HostFinding, q))
    if sev:
        query = query.where(_sev_clause(HostFinding, sev))
    total = db.execute(select(func.count()).select_from(query.subquery())).scalar_one()
    sort, dir, order_expr = resolve_sort(_LIST_SORT_COLUMNS, sort, dir)
    order_by = (order_expr, HostFinding.id) if order_expr is not None else (
        HostFinding.kev.desc(), HostFinding.severity_cvss_score.desc().nullslast(), HostFinding.first_seen_at.desc())
    findings = db.execute(
        query.order_by(*order_by).offset((page - 1) * FINDINGS_PAGE_SIZE).limit(FINDINGS_PAGE_SIZE)
    ).scalars().all()
    names = {h.id: h for h in db.execute(select(Host).where(Host.id.in_({f.host_id for f in findings}))).scalars()} if findings else {}
    sort_qs = "&".join(p for p in (
        f"status={status}" if status else "", f"q={q}" if q else "", "show=all" if show_all else "", f"sev={sev}" if sev else "") if p)
    extra_qs = sort_qs + (("&" if sort_qs else "") + f"sort={sort}&dir={dir}" if sort else "")
    return render_page(
        request, "infra_host_findings.html",
        {"findings": findings, "hosts": names, "status_filter": status, "statuses": statuses, "show_all": show_all, "hidden_count": hidden,
         "q": q, "page": page, "page_size": FINDINGS_PAGE_SIZE, "total": total, "extra_qs": extra_qs, "sort_qs": sort_qs,
         "sev": sev, "sort": sort, "dir": dir,
         "rhel_validated": _settings.rhel_validated},
        user=user,
    )


@router.get("/infra/host-findings/export.csv")
def export_host_findings_csv(status: str = "", db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    return csv_response(HOST_FIELDS, host_rows(db, status), "host_findings.csv")


@router.get("/infra/host-findings/export.json")
def export_host_findings_json(status: str = "", db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    return json_response(host_rows(db, status), "host_findings.json")


@router.post("/infra/host-findings/{finding_id}/status")
def update_host_finding_status(
    finding_id: int, new_status: str = Form(""), reason: str = Form(""), db: DbSession = Depends(get_db),
    user: User = Depends(require_admin), _csrf: None = Depends(require_csrf),
):
    finding = db.get(HostFinding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="bulgu bulunamadi")
    try:
        old, new, cleaned = apply_manual_status(db, finding, HostFindingEvent, new_status, user.username, reason)
    except StatusError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    record_audit(db, user, "finding_status_changed", "host_finding", str(finding.id),
                 {"from": old, "to": new, "reason": cleaned})
    return RedirectResponse(f"/infra/host-findings/{finding_id}", status_code=303)


@router.get("/infra/host-findings/{finding_id}")
def host_finding_detail(request: Request, finding_id: int, db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    finding = db.get(HostFinding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="bulgu bulunamadi")
    host = db.get(Host, finding.host_id)
    events: List[HostFindingEvent] = db.execute(
        select(HostFindingEvent).where(HostFindingEvent.finding_id == finding_id).order_by(HostFindingEvent.created_at.desc())
    ).scalars().all()
    return render_page(request, "infra_host_finding_detail.html", {"finding": finding, "host": host, "events": events,
                        "rhel_validated": _settings.rhel_validated,
                        "manual_statuses": sorted(MANUAL_ALLOWED_STATUSES)}, user=user)
