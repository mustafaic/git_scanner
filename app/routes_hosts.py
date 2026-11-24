"""V3-3 S1/S7: Sunucular (host OS CVE) -- liste, ekleme/devre disi/silme/"simdi tara" (SADECE admin, CSRF,
audit), kill-switch ve host bulgulari. SSH ozel anahtari panelde ASLA yok: `credential_ref` yalniz executor
anahtar dizinindeki dosya adidir. Host/paket/maintainer metinleri GUVENILMEYEN: Jinja autoescape."""

from __future__ import annotations

import datetime as dt
from typing import Dict, List

from fastapi import APIRouter, Depends, Form, HTTPException
from fastapi.responses import RedirectResponse
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as DbSession
from starlette.requests import Request

from app.auth_service import record_audit
from app.csrf import require_csrf
from app.deps import get_db, render_page, require_admin, require_user
from core.host_validation import ENVIRONMENTS, validate_host_input
from core.models import Host, HostFinding, HostFindingEvent, HostScan, User
from core.settings_store import HOST_KILL_SWITCH_KEY, get_setting, set_setting
from core.view_policy import host_default_view_clause

router = APIRouter()
OPEN = ("OPEN", "IN_PROGRESS", "REOPENED")

_ERROR_LABELS = {
    "hostname": "Sunucu adı geçersiz.", "ip": "IP adresi geçersiz.", "ssh_port": "SSH portu 1-65535 olmalı.",
    "ssh_user": "SSH kullanıcısı geçersiz (küçük harf/rakam/_/-; root yasak).",
    "environment": "Ortam prod veya nonprod olmalı.",
    "credential_ref": "Anahtar referansı ortamla başlamalı: 'prod-…' (prod) veya 'nonprod-…' (nonprod).",
    "host_key_format": "Host anahtarı biçimi geçersiz (örn. 'ssh-ed25519 AAAA…').",
    "host_key_base64": "Host anahtarı bozuk (base64).", "host_key_short": "Host anahtarı çok kısa.",
    "host_key_type_mismatch": "Anahtar türü ile içeriği uyuşmuyor.",
    "host_key_fingerprint_mismatch": "Yapıştırılan host anahtarının parmak izi, girdiğiniz beklenen parmak iziyle UYUŞMUYOR.",
    "scan_frequency": "Tarama sıklığı 1-336 saat olmalı.",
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
        {"hosts": hosts, "counts": counts, "latest": latest, "kill": kill_switch_state(db), "now": dt.datetime.now(dt.timezone.utc)},
        user=user,
    )


@router.get("/infra/servers/new")
def server_new_form(request: Request, user: User = Depends(require_admin)):
    return render_page(request, "infra_server_form.html", {"errors": [], "form": {}, "environments": ENVIRONMENTS}, user=user)


@router.post("/infra/servers")
def server_create(
    request: Request, hostname: str = Form(""), ip: str = Form(""), ssh_port: str = Form("22"), ssh_user: str = Form(""),
    credential_ref: str = Form(""), host_key: str = Form(""), expected_fingerprint: str = Form(""), environment: str = Form(""),
    owner: str = Form(""), scan_frequency_hours: str = Form(""),
    db: DbSession = Depends(get_db), user: User = Depends(require_admin), _csrf: None = Depends(require_csrf),
):
    inp, errors = validate_host_input(hostname, ip, ssh_port, ssh_user, credential_ref, host_key, environment, owner,
                                      scan_frequency_hours, expected_fingerprint)
    form = {"hostname": hostname, "ip": ip, "ssh_port": ssh_port, "ssh_user": ssh_user, "credential_ref": credential_ref,
            "host_key": host_key, "expected_fingerprint": expected_fingerprint, "environment": environment, "owner": owner,
            "scan_frequency_hours": scan_frequency_hours}
    if inp is None:
        return render_page(request, "infra_server_form.html",
                           {"errors": [_ERROR_LABELS.get(e, e) for e in errors], "form": form, "environments": ENVIRONMENTS},
                           user=user, status_code=400)
    host = Host(hostname=inp.hostname, ip=inp.ip, ssh_port=inp.ssh_port, ssh_user=inp.ssh_user, credential_ref=inp.credential_ref,
                host_key=inp.host_key, host_key_fingerprint=inp.host_key_fingerprint, environment=inp.environment, owner=inp.owner,
                scan_frequency_hours=inp.scan_frequency_hours)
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


def _host_or_404(db: DbSession, host_id: int) -> Host:
    host = db.get(Host, host_id)
    if host is None:
        raise HTTPException(status_code=404, detail="sunucu bulunamadi")
    return host


@router.get("/infra/servers/{host_id}")
def server_detail(request: Request, host_id: int, show: str = "", db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    host = _host_or_404(db, host_id)
    scans = db.execute(select(HostScan).where(HostScan.host_id == host_id).order_by(HostScan.id.desc()).limit(15)).scalars().all()
    latest = next((s for s in scans if s.status in ("success", "partial")), None)
    base = select(HostFinding).where(HostFinding.host_id == host_id, HostFinding.lifecycle_status.in_(OPEN))
    show_all = show == "all"
    hidden = 0
    if not show_all:
        hidden = db.execute(select(func.count()).select_from(base.where(~host_default_view_clause()).subquery())).scalar_one()
        base = base.where(host_default_view_clause())
    findings = db.execute(
        base.order_by(HostFinding.kev.desc(), HostFinding.severity_cvss_score.desc().nullslast(), HostFinding.canonical_vulnerability_id).limit(1000)
    ).scalars().all()
    return render_page(
        request, "infra_server_detail.html",
        {"host": host, "scans": scans, "latest": latest, "findings": findings, "show_all": show_all, "hidden_count": hidden,
         "kill": kill_switch_state(db)},
        user=user,
    )


@router.post("/infra/servers/{host_id}/toggle")
def server_toggle(host_id: int, db: DbSession = Depends(get_db), user: User = Depends(require_admin), _csrf: None = Depends(require_csrf)):
    host = _host_or_404(db, host_id)
    host.enabled = not host.enabled
    record_audit(db, user, "host_enabled_changed", "host", str(host.id), {"hostname": host.hostname, "enabled": host.enabled})
    return RedirectResponse(f"/infra/servers/{host_id}", status_code=303)


@router.post("/infra/servers/{host_id}/scan-now")
def server_scan_now(host_id: int, db: DbSession = Depends(get_db), user: User = Depends(require_admin), _csrf: None = Depends(require_csrf)):
    host = _host_or_404(db, host_id)
    host.last_collect_at = None  # executor siradaki dongude alir (esik/kill-switch kurallari gecerli)
    record_audit(db, user, "host_scan_requested", "host", str(host.id), {"hostname": host.hostname})
    return RedirectResponse(f"/infra/servers/{host_id}", status_code=303)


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


@router.get("/infra/host-findings")
def host_findings(
    request: Request, status: str = "", show: str = "", db: DbSession = Depends(get_db), user: User = Depends(require_user)
):
    statuses = ["OPEN", "IN_PROGRESS", "REOPENED", "RESOLVED", "FALSE_POSITIVE", "NOT_AFFECTED", "ACCEPTED_RISK"]
    query = select(HostFinding)
    if status in statuses:
        query = query.where(HostFinding.lifecycle_status == status)
    else:
        status = ""
        query = query.where(HostFinding.lifecycle_status.in_(OPEN))
    show_all = show == "all"
    hidden = 0
    if not show_all:
        hidden = db.execute(select(func.count()).select_from(query.where(~host_default_view_clause()).subquery())).scalar_one()
        query = query.where(host_default_view_clause())
    findings = db.execute(
        query.order_by(HostFinding.kev.desc(), HostFinding.severity_cvss_score.desc().nullslast(), HostFinding.first_seen_at.desc()).limit(500)
    ).scalars().all()
    names = {h.id: h for h in db.execute(select(Host).where(Host.id.in_({f.host_id for f in findings}))).scalars()} if findings else {}
    return render_page(
        request, "infra_host_findings.html",
        {"findings": findings, "hosts": names, "status_filter": status, "statuses": statuses, "show_all": show_all, "hidden_count": hidden},
        user=user,
    )


@router.get("/infra/host-findings/{finding_id}")
def host_finding_detail(request: Request, finding_id: int, db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    finding = db.get(HostFinding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="bulgu bulunamadi")
    host = db.get(Host, finding.host_id)
    events: List[HostFindingEvent] = db.execute(
        select(HostFindingEvent).where(HostFindingEvent.finding_id == finding_id).order_by(HostFindingEvent.created_at.desc())
    ).scalars().all()
    return render_page(request, "infra_host_finding_detail.html", {"finding": finding, "host": host, "events": events}, user=user)
