"""Sistem Sagligi sayfasi: onceki "Bugun" ekranindaki heartbeat / advisory tazeligi bilgileri ve altyapi
sagligi tek yerde. SALT-OKUNUR."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session as DbSession
from starlette.requests import Request

from app.deps import get_db, render_page, require_user
from app.health_queries import build_health
from core.access import scope_for_user
from core.config import load_settings
from core.models import User

router = APIRouter()
_settings = load_settings()


@router.get("/health")
def health_page(request: Request, db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    return render_page(request, "health.html", {"health": build_health(db, _settings, scope=scope_for_user(db, user))}, user=user)
