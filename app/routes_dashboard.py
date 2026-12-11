"""Ozet ekrani: uc kategori (repo, Docker imaji, sunucu) icin ayri genel ozet; ayrintilar
/analytics/{repos,images,servers} sayfalarinda, sistem sagligi /health'te. SALT-OKUNUR.

`app` servisi orchestrator modullerini import ETMEZ (bkz. deploy/Dockerfile.app)."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession
from starlette.requests import Request

from app.category_stats import totals
from app.deps import get_db, render_page, require_user
from app.health_queries import build_health
from app.infra_queries import container_assessments
from app.scan_history import last_run, list_runs
from core.access import AccessScope, FULL_ACCESS, scope_for_user
from core.config import load_settings
from core.eol import eol_status
from core.image_usage import digests_in_use
from core.models import Finding, Host, HostFinding, Image, ImageFinding, Repository, SecretFinding, User
from core.settings_store import SLA_DAYS_KEY, get_setting
from core.sla import merged_sla_days

router = APIRouter()
_settings = load_settings()


def _last_run_info(db: DbSession, category: str, scope: AccessScope = FULL_ACCESS) -> Optional[dict]:
    run = last_run(db, category, scope)
    if run is None:
        return None
    return {"id": run.id, "at": run.finished_at or run.started_at, "status": run.status}


def repo_summary(db: DbSession, sla_days: dict, scope: AccessScope = FULL_ACCESS) -> dict:
    return {
        "active": db.execute(select(func.count()).select_from(Repository).where(
            Repository.is_active.is_(True), scope.clause(Repository))).scalar_one(),
        "secrets": db.execute(
            select(func.count()).select_from(SecretFinding).where(
                SecretFinding.lifecycle_status == "OPEN", scope.clause(SecretFinding))).scalar_one(),
        "needs_review": db.execute(
            select(func.count()).select_from(Finding).where(
                Finding.verification_status == "NEEDS_REVIEW",
                Finding.lifecycle_status.in_(("OPEN", "IN_PROGRESS", "REOPENED")), scope.clause(Finding))).scalar_one(),
        "findings": totals(db, Finding, sla_days, scope.clause(Finding)), "last_run": _last_run_info(db, "repo", scope),
    }


def image_summary(db: DbSession, sla_days: dict, scope: AccessScope = FULL_ACCESS) -> dict:
    in_use = [d for d in digests_in_use(db) if scope.can_image(d)]
    images = db.execute(select(Image.status, Image.eosl).where(Image.digest.in_(in_use))).all() if in_use else []
    containers = container_assessments(db, _settings.host_image_scan_enabled, scope=scope)
    return {
        "images": len(images), "scanned": sum(1 for status, _ in images if status == "ready"),
        "eosl": sum(1 for _, eosl in images if eosl), "containers": len(containers),
        "not_assessed": sum(1 for c in containers if c["reason"]),
        "findings": totals(db, ImageFinding, sla_days, scope.clause(ImageFinding)),
        "last_run": _last_run_info(db, "image", scope),
    }


def host_summary(db: DbSession, sla_days: dict, scope: AccessScope = FULL_ACCESS) -> dict:
    hosts = db.execute(select(Host).where(scope.clause(Host))).scalars().all()
    return {
        "hosts": len(hosts),
        "collect_failed": sum(1 for h in hosts if h.enabled and h.last_collect_status == "failed"),
        "never": sum(1 for h in hosts if h.enabled and h.last_success_scan_at is None),
        "eol": sum(1 for h in hosts if h.eosl or (h.os_id and eol_status(h.os_id, h.os_version_id)[0] == "eol")),
        "findings": totals(db, HostFinding, sla_days, scope.clause(HostFinding)),
        "last_run": _last_run_info(db, "host", scope),
    }


@router.get("/")
def dashboard(request: Request, db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    scope = scope_for_user(db, user)
    sla_days = merged_sla_days(get_setting(db, SLA_DAYS_KEY))
    recent_runs, _total, _page = list_runs(db, "", page=1, page_size=5, scope=scope)
    return render_page(
        request, "dashboard.html",
        {"repos": repo_summary(db, sla_days, scope), "images": image_summary(db, sla_days, scope),
         "hosts": host_summary(db, sla_days, scope),
         "health": build_health(db, _settings, scope=scope), "recent_runs": recent_runs, "no_resources": scope.empty},
        user=user,
    )
