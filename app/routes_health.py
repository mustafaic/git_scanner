"""Sistem Sagligi sayfasi: onceki "Bugun" ekranindaki heartbeat / advisory tazeligi bilgileri ve altyapi
sagligi tek yerde. Tek yazma islemi: yoneticinin "Guncellemeleri denetle" istegi (core/update_check.py) --
panel indirme YAPMAZ, istegi kaydeder; orchestrator indirir ve sonucu yazar."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session as DbSession
from starlette.requests import Request

from app.auth_service import record_audit
from app.csrf import require_csrf
from app.deps import get_db, render_page, require_admin, require_user
from app.health_queries import build_health
from app.i18n import gettext as _
from core.access import scope_for_user
from core.config import load_settings
from core.models import User
from core.update_check import ADVISORY_UPDATE_KEY, in_progress, request_update, summarize, update_state

router = APIRouter()
_settings = load_settings()

_SOURCE_LABELS = {"kev": "CISA KEV", "epss": "EPSS", "trivy-db": "Trivy DB", "grype-db": "Grype DB"}


def _update_context(db: DbSession) -> dict:
    state = update_state(db)
    results = [
        {**row, "label": _SOURCE_LABELS.get(row.get("source"), (row.get("source") or "").replace("osv-", "OSV "))}
        for row in state.get("results") or []
    ]
    return {**state, "results": results, "busy": in_progress(state), "summary": summarize(results)}


@router.get("/health")
def health_page(request: Request, update: str = "", db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    context = {"health": build_health(db, _settings, scope=scope_for_user(db, user)), "update": _update_context(db)}
    if update == "requested":
        context["flash_ok"] = _("Güncelleme denetimi başlatıldı. Veritabanları indirilirken bu sayfa kendini günceller; birkaç dakika sürebilir.")
    elif update == "busy":
        context["flash_error"] = _("Zaten süren bir güncelleme denetimi var; bitmesini bekleyin.")
    return render_page(request, "health.html", context, user=user)


@router.post("/health/check-updates")
def check_updates(db: DbSession = Depends(get_db), user: User = Depends(require_admin), _csrf: None = Depends(require_csrf)):
    started = request_update(db, user.username, user.id)
    if started:
        record_audit(db, user, "advisory_update_requested", "settings", ADVISORY_UPDATE_KEY)
    return RedirectResponse(f"/health?update={'requested' if started else 'busy'}#db-updates", status_code=303)
