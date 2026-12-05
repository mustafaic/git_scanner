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
from core.config import load_settings
from core.eol import eol_status
from core.image_usage import digests_in_use
from core.models import Finding, Host, HostFinding, Image, ImageFinding, Repository, SecretFinding, User
from core.settings_store import SLA_DAYS_KEY, get_setting
from core.sla import merged_sla_days

router = APIRouter()
_settings = load_settings()


def _last_run_info(db: DbSession, category: str) -> Optional[dict]:
    run = last_run(db, category)
    if run is None:
        return None
    return {"at": run.finished_at or run.started_at, "status": run.status}


def repo_summary(db: DbSession, sla_days: dict) -> dict:
    return {
        "active": db.execute(select(func.count()).select_from(Repository).where(Repository.is_active.is_(True))).scalar_one(),
        "secrets": db.execute(
            select(func.count()).select_from(SecretFinding).where(SecretFinding.lifecycle_status == "OPEN")).scalar_one(),
        "needs_review": db.execute(
            select(func.count()).select_from(Finding).where(
                Finding.verification_status == "NEEDS_REVIEW",
                Finding.lifecycle_status.in_(("OPEN", "IN_PROGRESS", "REOPENED")))).scalar_one(),
        "findings": totals(db, Finding, sla_days), "last_run": _last_run_info(db, "repo"),
    }


def image_summary(db: DbSession, sla_days: dict) -> dict:
    in_use = digests_in_use(db)
    images = db.execute(select(Image.status, Image.eosl).where(Image.digest.in_(in_use))).all() if in_use else []
    containers = container_assessments(db, _settings.host_image_scan_enabled)
    return {
        "images": len(images), "scanned": sum(1 for status, _ in images if status == "ready"),
        "eosl": sum(1 for _, eosl in images if eosl), "containers": len(containers),
        "not_assessed": sum(1 for c in containers if c["reason"]),
        "findings": totals(db, ImageFinding, sla_days), "last_run": _last_run_info(db, "image"),
    }


def host_summary(db: DbSession, sla_days: dict) -> dict:
    hosts = db.execute(select(Host)).scalars().all()
    return {
        "hosts": len(hosts),
        "collect_failed": sum(1 for h in hosts if h.enabled and h.last_collect_status == "failed"),
        "never": sum(1 for h in hosts if h.enabled and h.last_success_scan_at is None),
        "eol": sum(1 for h in hosts if h.eosl or (h.os_id and eol_status(h.os_id, h.os_version_id)[0] == "eol")),
        "findings": totals(db, HostFinding, sla_days), "last_run": _last_run_info(db, "host"),
    }


@router.get("/")
def dashboard(request: Request, db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    sla_days = merged_sla_days(get_setting(db, SLA_DAYS_KEY))
    recent_runs, _total = list_runs(db, "", page=1, page_size=5)
    return render_page(
        request, "dashboard.html",
        {"repos": repo_summary(db, sla_days), "images": image_summary(db, sla_days), "hosts": host_summary(db, sla_days),
         "health": build_health(db, _settings), "recent_runs": recent_runs},
        user=user,
    )
