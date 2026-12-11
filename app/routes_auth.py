"""Giris/cikis (master_prompt.md 5 "Uygulama guvenligi"). Oturum cerezi
HttpOnly + (konfigure edilebilir) Secure + SameSite=Lax; bosta zaman
asimi ve TTL app/auth_service.py'de (SESSION_TTL_SECONDS/IDLE)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy.orm import Session as DbSession

from app.auth_service import SESSION_TTL_SECONDS, authenticate, create_session, record_audit, revoke_session
from app.csrf import require_csrf
from app.deps import SESSION_COOKIE_NAME, get_current_user, get_db, render_page
from app.i18n import LANG_COOKIE, N_, gettext as _, normalize, safe_next
from core.config import load_settings

router = APIRouter()
_settings = load_settings()

_ERROR_MESSAGES = {
    "invalid_credentials": N_("Kullanıcı adı veya parola hatalı."),
    "account_locked": N_("Hesap çok sayıda hatalı girişten dolayı geçici olarak kilitli, lütfen sonra tekrar deneyin."),
}


@router.post("/lang")
def set_language(lang: str = Form(""), next: str = Form("/"), _csrf: None = Depends(require_csrf)):
    """Arayuz dilini (tr/en) cerezde saklar ve kullaniciyi bulundugu sayfaya geri gonderir.
    Oturum gerektirmez (giris sayfasinda da secilebilir); `next` yalniz goreli yol olabilir."""
    response = RedirectResponse(safe_next(next), status_code=303)
    response.set_cookie(
        LANG_COOKIE, normalize(lang), max_age=365 * 24 * 3600, httponly=True,
        secure=_settings.session_cookie_secure, samesite="lax", path="/",
    )
    return response


def _login_target(value: str) -> str:
    target = safe_next(value)
    return "/" if target.partition("?")[0].rstrip("/") == "/login" else target


@router.get("/login", response_class=HTMLResponse)
def login_form(request: Request, next: str = "/", user=Depends(get_current_user)):
    target = _login_target(next)
    if user is not None:
        return RedirectResponse(target, status_code=303)
    return render_page(request, "login.html", {"error": None, "username": None, "next": target})


@router.post("/login", response_class=HTMLResponse)
async def login_submit(
    request: Request,
    username: str = Form(""),
    password: str = Form(""),
    next: str = Form("/"),
    db: DbSession = Depends(get_db),
    _csrf: None = Depends(require_csrf),
):
    target = _login_target(next)
    user, error = authenticate(db, username, password)
    if error is not None:
        return render_page(
            request,
            "login.html",
            {"error": _ERROR_MESSAGES.get(error, _("Giriş başarısız.")), "username": username, "next": target},
            status_code=401,
        )

    token = create_session(db, user)
    response = RedirectResponse(target, status_code=303)
    response.set_cookie(
        SESSION_COOKIE_NAME, token, httponly=True, secure=_settings.session_cookie_secure,
        samesite="lax", path="/", max_age=SESSION_TTL_SECONDS,
    )
    return response


@router.post("/logout")
def logout(request: Request, db: DbSession = Depends(get_db), _csrf: None = Depends(require_csrf)):
    token = request.cookies.get(SESSION_COOKIE_NAME)
    user = get_current_user(request, db)
    if token:
        revoke_session(db, token)
    if user is not None:
        record_audit(db, user, "logout", "user", str(user.id))
    response = RedirectResponse("/login", status_code=303)
    response.delete_cookie(SESSION_COOKIE_NAME, path="/")
    return response
