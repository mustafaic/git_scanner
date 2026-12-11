"""A10 kullanıcı yönetimi -- SADECE admin (master_prompt.md 6 A10).
Oluşturma/aktif-pasif/parola sıfırlama rol farkı olmadan panelden yapılır
(TOTP (2FA) kaldırıldığı için admin oluşturmanın bir "sır paylaşma
seremonisi" gerektirmesi SON BULDU, bkz. docs/ASSUMPTIONS.md #14) --
`tools/create_admin.py` artık SADECE ilk bootstrap (henuz panelde giris
yapabilecek hicbir kullanici yokken) icin gereklidir."""

from __future__ import annotations

import datetime as dt
import re
from typing import List, Optional

from fastapi import APIRouter, Depends, Form, HTTPException
from fastapi.responses import RedirectResponse
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session as DbSession
from starlette.requests import Request

from app.i18n import N_, gettext as _
from app.auth_service import record_audit
from app.csrf import require_csrf
from app.deps import get_db, render_page, require_admin
from core import auth
from core.access import (
    KIND_HOST, KIND_IMAGE, KIND_REPO, owned_keys, owner_counts, owner_labels, resource_choices, scope_for_user, set_owned,
)
from core.config import load_settings
from core.models import ApiToken, ResourceOwner, Session as UserSession, User
from core.owner_assignment import run_auto_assignment, set_github_login
from core.notifications import parse_domains, split_recipients

router = APIRouter()
_settings = load_settings()

EMAIL_MAX = 254
_EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})+$")


def _clean_email(raw: str) -> tuple[Optional[str], Optional[str]]:
    """(adres | None, hata | None). Bos = adres yok. Izinli alan adi listesi tanimliysa disindaki adres reddedilir
    (orchestrator zaten gondermez; sessizce "gidecek" gibi gorunmesin)."""
    email = (raw or "").strip()
    if not email:
        return None, None
    if len(email) > EMAIL_MAX or not _EMAIL_RE.fullmatch(email):
        return None, N_("E-posta adresi geçersiz.")
    domains = parse_domains(_settings.smtp_allowed_recipient_domains)
    if domains and not split_recipients([email], domains)[0]:
        return None, N_("E-posta adresi izinli alan adlarından birinde olmalı.")
    return email, None


def _users_page(request: Request, db: DbSession, user: User, error=None, status_code: int = 200):
    users = db.execute(select(User).order_by(User.username)).scalars().all()
    return render_page(request, "users.html", {"users": users, "error": error, "now": dt.datetime.now(dt.timezone.utc),
                                               "owned": owner_counts(db)},
                       user=user, status_code=status_code)


@router.get("/users")
def list_users(request: Request, db: DbSession = Depends(get_db), user: User = Depends(require_admin)):
    return _users_page(request, db, user)


@router.post("/users")
def create_user(
    request: Request,
    username: str = Form(""),
    password: str = Form(""),
    role: str = Form("viewer"),
    email: str = Form(""),
    db: DbSession = Depends(get_db),
    user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    if role not in ("admin", "viewer"):
        raise HTTPException(status_code=400, detail="gecersiz rol")
    clean_email, email_error = _clean_email(email)
    if email_error:
        return _users_page(request, db, user, email_error, 400)

    username = username.strip()
    if not 1 <= len(username) <= 100:  # kolon siniri
        return _users_page(request, db, user, _("Kullanıcı adı zorunlu (en çok 100 karakter)."), 400)

    existing = db.execute(select(User).where(User.username == username)).scalar_one_or_none()
    if existing is not None:
        return _users_page(request, db, user, f"'{username}' zaten mevcut.", 400)

    ok, reason = auth.check_password_policy(password)
    if not ok:
        return _users_page(request, db, user, reason, 400)

    new_user = User(username=username, password_hash=auth.hash_password(password), role=role, email=clean_email)
    db.add(new_user)
    db.flush()
    record_audit(db, user, "user_created", "user", str(new_user.id),
                 {"username": username, "role": role, "email": bool(clean_email)})
    # Goruntuleyici kaynak atanmadan hicbir sey goremez: dogrudan atama sayfasina gidilir.
    target = f"/users/{new_user.id}/resources" if role == "viewer" else "/users"
    return RedirectResponse(target, status_code=303)


@router.post("/users/{user_id}/toggle-active")
def toggle_active(
    user_id: int,
    db: DbSession = Depends(get_db),
    user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(status_code=404, detail="kullanici bulunamadi")
    if target.id == user.id:
        raise HTTPException(status_code=400, detail="kendi hesabinizi devre disi birakamazsiniz")
    target.is_active = not target.is_active
    record_audit(db, user, "user_active_toggled", "user", str(target.id), {"is_active": target.is_active})
    return RedirectResponse("/users", status_code=303)


@router.post("/users/{user_id}/reset-password")
def reset_password(
    request: Request,
    user_id: int,
    new_password: str = Form(""),
    db: DbSession = Depends(get_db),
    user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(status_code=404, detail="kullanici bulunamadi")
    ok, reason = auth.check_password_policy(new_password)
    if not ok:
        return _users_page(request, db, user, reason, 400)

    target.password_hash = auth.hash_password(new_password)
    target.failed_login_attempts = 0
    target.locked_until = None
    record_audit(db, user, "user_password_reset", "user", str(target.id))
    return RedirectResponse("/users", status_code=303)


@router.post("/users/{user_id}/delete")
def delete_user(
    request: Request,
    user_id: int,
    db: DbSession = Depends(get_db),
    user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Kalici silme (2026-12-06 kullanici istegi). Oturumlari ve API token'lari da silinir (users'a FK yok,
    yetim kayit kalmasin); denetim kaydi append-only kalir -- actor_username sayesinde gecmis okunur.
    Kendi hesabini ve SON aktif yoneticiyi silmek engellenir (panel yonetimsiz kalmasin)."""
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(status_code=404, detail="kullanici bulunamadi")
    if target.id == user.id:
        return _users_page(request, db, user, _("Kendi hesabınızı silemezsiniz."), 400)
    if target.role == "admin" and target.is_active:
        other_admins = db.execute(
            select(func.count()).select_from(User).where(User.role == "admin", User.is_active.is_(True), User.id != target.id)
        ).scalar_one()
        if other_admins == 0:
            return _users_page(request, db, user, _("Son aktif yönetici silinemez."), 400)
    username, role = target.username, target.role
    revoked_tokens = db.execute(delete(ApiToken).where(ApiToken.user_id == target.id)).rowcount
    db.execute(delete(UserSession).where(UserSession.user_id == target.id))
    db.delete(target)
    record_audit(db, user, "user_deleted", "user", str(user_id),
                 {"username": username, "role": role, "api_tokens_deleted": revoked_tokens})
    return RedirectResponse("/users", status_code=303)


# --- kaynak sahipligi (2026-12-10) ---------------------------------------------------------------------------


def _resources_page(request: Request, db: DbSession, user: User, target: User, *, error: Optional[str] = None,
                    flash_ok: Optional[str] = None, status_code: int = 200):
    keys = owned_keys(db, target.id)
    choices = resource_choices(db)
    # Silinmis / artik gorulmeyen kaynaga ait atama da listede kalsin (kaldirilabilsin).
    for kind in (KIND_REPO, KIND_HOST, KIND_IMAGE):
        known = {c["key"] for c in choices[kind]}
        choices[kind] += [{"key": k, "label": k, "missing": True} for k in sorted(keys[kind] - known)]
    scope = scope_for_user(db, target)
    auto_repos = {key for (key,) in db.execute(select(ResourceOwner.resource_key).where(
        ResourceOwner.user_id == target.id, ResourceOwner.resource_type == KIND_REPO, ResourceOwner.source == "auto"))}
    return render_page(
        request, "user_resources.html",
        {"target": target, "choices": choices, "owned": keys, "labels": owner_labels(db, keys), "auto_repos": auto_repos,
         "image_digest_count": len(scope.image_digests), "error": error, "flash_ok": flash_ok,
         "mail_domains": parse_domains(_settings.smtp_allowed_recipient_domains)},
        user=user, status_code=status_code)


def _target_or_404(db: DbSession, user_id: int) -> User:
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(status_code=404, detail="kullanici bulunamadi")
    return target


@router.get("/users/{user_id}/resources")
def user_resources(request: Request, user_id: int, saved: int = 0, db: DbSession = Depends(get_db),
                   user: User = Depends(require_admin)):
    target = _target_or_404(db, user_id)
    return _resources_page(request, db, user, target, flash_ok=_("Kaynaklar kaydedildi.") if saved else None)


@router.post("/users/{user_id}/resources")
def update_user_resources(
    request: Request,
    user_id: int,
    email: str = Form(""),
    github_login: Optional[str] = Form(None),
    repo: List[str] = Form([]),
    host: List[str] = Form([]),
    image: List[str] = Form([]),
    db: DbSession = Depends(get_db),
    user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Kullanicinin e-posta adresi + sahip oldugu repo / sunucu / imaj adlari TEK formda (tam liste; isaretli
    olmayan kaldirilir). Yonetici zaten her seyi gordugu icin atama yalniz goruntuleyicilerde anlamlidir ama
    rol sonradan degisirse kaybolmasin diye engellenmez."""
    target = _target_or_404(db, user_id)
    clean_email, email_error = _clean_email(email)
    if email_error:
        return _resources_page(request, db, user, target, error=email_error, status_code=400)
    valid = {kind: {c["key"] for c in rows} for kind, rows in resource_choices(db).items()}
    current = owned_keys(db, target.id)
    changes = {}
    for kind, submitted in ((KIND_REPO, repo), (KIND_HOST, host), (KIND_IMAGE, image)):
        # Yalniz bilinen kaynaklar eklenebilir; mevcut (artik gorulmeyen) atama korunabilir.
        wanted = [k for k in submitted if k in valid[kind] or k in current[kind]]
        changes[kind] = set_owned(db, target.id, kind, wanted, created_by=user.id)
    email_changed = (target.email or None) != clean_email
    target.email = clean_email
    login_changed = False
    if github_login is not None:  # alan formda yoksa (eski istemci) eslesme korunur
        before = target.github_login
        login_error = set_github_login(db, target, github_login)
        if login_error:
            db.rollback()
            return _resources_page(request, db, user, target, error=_(login_error), status_code=400)
        login_changed = target.github_login != before
    record_audit(db, user, "user_resources_updated", "user", str(target.id), {
        "username": target.username, "email_changed": email_changed, "github_login_changed": login_changed,
        **{f"{kind}_{op}": changes[kind][op] for kind in changes for op in ("added", "removed") if changes[kind][op]},
    })
    if login_changed:
        for change in run_auto_assignment(db, user.id):
            record_audit(db, user, "owner_assigned", "repo", str(change["repo_id"]), change)
    return RedirectResponse(f"/users/{target.id}/resources?saved=1", status_code=303)
