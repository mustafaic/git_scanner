"""Admin-only resource ownership and repository assignment rules."""

from __future__ import annotations

from typing import Dict, List

from fastapi import APIRouter, Depends, Form, HTTPException
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession
from starlette.requests import Request

from app.auth_service import record_audit
from app.csrf import require_csrf
from app.deps import get_db, render_page, require_admin
from app.i18n import N_, gettext as _
from core import owner_assignment as oa
from app.routes_users import _users_page
from core.access import owner_names_by_key, resource_options
from core.models import Repository, User

router = APIRouter()

_TABS = ("all", "suggest", "no_match", "manual", "no_data")
_NOTICES = {
    "settings": N_("Sahip atama kuralı kaydedildi."),
    "sync": N_("Commit verisi yenileme isteği alındı. Repolar GitHub'dan çekilirken bu sayfa kendini günceller."),
    "busy": N_("Zaten süren bir yenileme var; bitmesini bekleyin."),
    "applied": N_("Sahip önerileri uygulandı."),
    "nothing": N_("Uygulanacak öneri yok."),
    "locked": N_("Bu repoda otomatik atama kapatıldı."),
    "unlocked": N_("Bu repoda otomatik atama yeniden açıldı."),
    "saved": N_("Sorumlular kaydedildi."),
}
_STATUS_ORDER = {oa.STATUS_SUGGEST: 0, oa.STATUS_NO_MATCH: 1, oa.STATUS_NO_DATA: 2, oa.STATUS_OK: 3, oa.STATUS_MANUAL: 4,
                 oa.STATUS_LOCKED: 5, "inactive": 6}


def _tab_of(status: str) -> str:
    if status in (oa.STATUS_MANUAL, oa.STATUS_LOCKED):
        return "manual"
    return status


@router.get("/owners")
def owners_page(request: Request, tab: str = "all", notice: str = "", kind: str = "repo", page: int = 1,
                db: DbSession = Depends(get_db), user: User = Depends(require_admin)):
    if kind not in ("repo", "host", "image"):
        raise HTTPException(404)
    context = {"kind": kind, "flash_ok": _(_NOTICES[notice]) if notice in _NOTICES and notice != "busy" else None,
               "flash_error": _(_NOTICES["busy"]) if notice == "busy" else None}
    if kind != "repo":
        items = resource_options(db, kind)
        context.update(items=items, owners=owner_names_by_key(db, kind, (item["key"] for item in items)))
        return render_page(request, "owners.html", context, user=user)
    tab = tab if tab in _TABS else "all"
    settings = oa.assignment_settings(db)
    plans = oa.plan_repos(db, settings, include_inactive=True)
    counts: Dict[str, int] = {t: 0 for t in _TABS}
    counts["all"] = len(plans)
    for plan in plans:
        status_tab = _tab_of(plan.status)
        if status_tab in counts:
            counts[status_tab] += 1
    shown = [p for p in plans if tab == "all" or _tab_of(p.status) == tab]
    shown.sort(key=lambda p: (_STATUS_ORDER.get(p.status, 9), p.repo.full_name.lower()))
    users = db.execute(select(User).where(User.is_active.is_(True)).order_by(User.username)).scalars().all()
    sync = oa.sync_state(db)
    mapped_logins = {u.github_login.lower() for u in users if u.github_login}
    pages = max(1, (len(shown) + 99) // 100)
    page = min(pages, max(1, page))
    context.update(settings=settings, plans=shown[(page - 1) * 100:page * 100], page=page, pages=pages,
                   counts=counts, tab=tab, mapped_logins=mapped_logins, pending=counts["suggest"],
                   sync=sync, syncing=oa.sync_in_progress(sync))
    return render_page(request, "owners.html", context, user=user)


def _back(notice: str, tab: str = "all") -> RedirectResponse:
    return RedirectResponse(f"/owners?notice={notice}" + (f"&tab={tab}" if tab != "all" else ""), status_code=303)


def _audit_changes(db: DbSession, user: User, changes: List[dict]) -> None:
    for change in changes:
        record_audit(db, user, "owner_assigned", "repo", str(change["repo_id"]), change)


@router.post("/owners/settings")
def save_owner_settings(
    mode: str = Form(...), fallback: bool = Form(False),
    db: DbSession = Depends(get_db), user: User = Depends(require_admin), _csrf: None = Depends(require_csrf),
):
    if mode not in oa.MODES:
        raise HTTPException(status_code=400, detail="gecersiz mod")
    saved = oa.save_settings(db, mode, fallback, user.id)
    record_audit(db, user, "owner_assignment_settings_updated", "settings", oa.OWNER_ASSIGNMENT_KEY, saved)
    _audit_changes(db, user, oa.run_auto_assignment(db, user.id))
    if oa.request_sync(db, user.username, user.id):
        record_audit(db, user, "owner_sync_requested", "settings", oa.OWNER_SYNC_REQUEST_KEY)
    return _back("settings")


@router.post("/owners/sync")
def request_owner_sync(db: DbSession = Depends(get_db), user: User = Depends(require_admin),
                       _csrf: None = Depends(require_csrf)):
    if not oa.request_sync(db, user.username, user.id):
        return _back("busy")
    record_audit(db, user, "owner_sync_requested", "settings", oa.OWNER_SYNC_REQUEST_KEY)
    return _back("sync")


@router.post("/owners/apply")
def apply_suggestions(db: DbSession = Depends(get_db), user: User = Depends(require_admin),
                      _csrf: None = Depends(require_csrf)):
    """Bekleyen TUM onerileri onaylar (kural 'oneri' ya da 'otomatik' iken)."""
    plans = [p for p in oa.plan_repos(db) if p.status == oa.STATUS_SUGGEST]
    changes = oa.apply_plan(db, plans, actor_id=user.id)
    _audit_changes(db, user, changes)
    return _back("applied" if changes else "nothing", "suggest")


@router.post("/owners/repos/{repo_id}/apply")
def apply_one(repo_id: int, tab: str = Form("all"), db: DbSession = Depends(get_db),
              user: User = Depends(require_admin), _csrf: None = Depends(require_csrf)):
    plans = [p for p in oa.plan_repos(db) if p.repo.github_repo_id == repo_id and p.status == oa.STATUS_SUGGEST]
    changes = oa.apply_plan(db, plans, actor_id=user.id)
    _audit_changes(db, user, changes)
    return _back("applied" if changes else "nothing", tab if tab in _TABS else "all")


@router.post("/owners/repos/{repo_id}/lock")
def toggle_lock(repo_id: int, tab: str = Form("all"), db: DbSession = Depends(get_db),
                user: User = Depends(require_admin), _csrf: None = Depends(require_csrf)):
    repo = db.get(Repository, repo_id)
    if repo is None:
        raise HTTPException(status_code=404, detail="repo bulunamadi")
    repo.owner_locked = not repo.owner_locked
    record_audit(db, user, "owner_auto_locked" if repo.owner_locked else "owner_auto_unlocked", "repo", str(repo_id),
                 {"repo": repo.full_name})
    if not repo.owner_locked:
        _audit_changes(db, user, oa.run_auto_assignment(db, user.id))
    return _back("locked" if repo.owner_locked else "unlocked", tab if tab in _TABS else "all")


@router.post("/owners/map")
def map_logins(
    request: Request, login: List[str] = Form([]), user_id: List[str] = Form([]),
    db: DbSession = Depends(get_db), user: User = Depends(require_admin), _csrf: None = Depends(require_csrf),
):
    """Eslesmeyen yazarlari panel kullanicilarina esler: `login[i]` -> `user_id[i]` (bos = atla)."""
    mapped = []
    for gh_login, uid in zip(login, user_id):
        if not uid.strip().isdigit():
            continue
        target = db.get(User, int(uid))
        if target is None or not target.is_active or target.github_login:
            db.rollback()
            return _users_page(request, db, user, error=_("Kullanıcı zaten eşleşmiş veya etkin değil."), status_code=400)
        error = oa.set_github_login(db, target, gh_login)
        if error:
            db.rollback()
            return _users_page(request, db, user, error=_(error), status_code=400)
        mapped.append({"user": target.username, "github_login": gh_login})
    if mapped:
        record_audit(db, user, "owner_github_logins_mapped", "user", None, {"mapped": mapped})
        _audit_changes(db, user, oa.run_auto_assignment(db, user.id))
    return RedirectResponse("/users?mapped=1", status_code=303)


@router.post("/owners/users/{user_id}/login")
def set_user_login(
    request: Request, user_id: int, github_login: str = Form(""),
    db: DbSession = Depends(get_db), user: User = Depends(require_admin), _csrf: None = Depends(require_csrf),
):
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(status_code=404, detail="kullanici bulunamadi")
    before = target.github_login
    error = oa.set_github_login(db, target, github_login)
    if error:
        db.rollback()
        return _users_page(request, db, user, error=_(error), status_code=400)
    if target.github_login != before:
        record_audit(db, user, "user_github_login_updated", "user", str(target.id),
                     {"username": target.username, "github_login": target.github_login})
        _audit_changes(db, user, oa.run_auto_assignment(db, user.id))
    return RedirectResponse("/users?mapped=1", status_code=303)
