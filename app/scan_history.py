"""Tarama gecmisi: `scan_runs` tablosunun repo/imaj/sunucu kategorilerine gore
birlesik zaman cizelgesi gorunumu (kullanici istegi: ana sayfa "gecmise donuk
tarama verisi yok" geri bildirimi). YENI BIR TABLO/MIGRATION YOK -- scan_runs
zaten run_type/status/started_at/finished_at/details tasiyor, bu sadece sunum
katmani. Satir bazinda severity dagilimi TUTULMUYOR (orchestrator sadece
created/resolved/reopened/findings sayar, bkz. orchestrator/hosts.py::
match_host_scan) -- icat etmek yerine var olan gercek veri kullanilir."""

from __future__ import annotations

from typing import Optional

from sqlalchemy import func, or_, select, true
from sqlalchemy.orm import Session as DbSession

from app.i18n import N_, gettext as _
from core.access import AccessScope, FULL_ACCESS
from core.models import Host, Repository, ScanRun

CATEGORY_RUN_TYPES: dict[str, tuple[str, ...]] = {
    "repo": ("extraction", "immediate_match", "daily_match", "secret_scan"),
    "image": ("image_scan",),
    "host": ("host_scan",),
}
_RUN_TYPE_CATEGORY = {rt: cat for cat, types in CATEGORY_RUN_TYPES.items() for rt in types}
CATEGORY_LABELS: dict[str, str] = {"repo": N_("Repo"), "image": N_("İmaj"), "host": N_("Sunucu")}


def run_category(run_type: str) -> str:
    return _RUN_TYPE_CATEGORY.get(run_type, run_type)


def _target_label(run: ScanRun, repo_names: dict, host_names: dict) -> str:
    category = run_category(run.run_type)
    details = run.details or {}
    if category == "repo":
        if run.repo_id is None:
            # Hat B: tek bir repo degil, tum repolarin envanteri yeni yayimlanan aciklarla yeniden eslestirilir.
            return _("Tüm repolar (yeni açık eşleştirmesi)") if run.run_type == "daily_match" else "-"
        return repo_names.get(run.repo_id, f"repo #{run.repo_id}")
    if category == "host":
        host_id = details.get("host_id")
        return host_names.get(host_id, f"sunucu #{host_id}") if host_id else "-"
    if category == "image":
        digest = details.get("digest")
        return digest[7:19] if digest else "-"
    return "-"


def annotate(db: DbSession, runs: list[ScanRun]) -> list[dict]:
    """Her run'a kategori, hedef adi ve ozet bulgu sayilarini (varsa) ekler."""
    repo_ids = {r.repo_id for r in runs if r.repo_id is not None}
    host_ids = {(r.details or {}).get("host_id") for r in runs if run_category(r.run_type) == "host"}
    host_ids.discard(None)
    repo_names: dict = {}
    if repo_ids:
        rows = db.execute(select(Repository.github_repo_id, Repository.full_name).where(Repository.github_repo_id.in_(repo_ids))).all()
        repo_names = dict(rows)
    host_names: dict = {}
    if host_ids:
        rows = db.execute(select(Host.id, Host.hostname).where(Host.id.in_(host_ids))).all()
        host_names = dict(rows)
    out = []
    for run in runs:
        details = run.details or {}
        out.append({
            "run": run, "category": run_category(run.run_type), "target": _target_label(run, repo_names, host_names),
            "created": details.get("created"), "resolved": details.get("resolved"), "reopened": details.get("reopened"),
            "findings": details.get("findings"),
        })
    return out


def run_scope_clause(scope: AccessScope):
    """Goruntuleyici yalniz kendi kaynaklarinin taramalarini gorur: repo kosulari `repo_id`, sunucu ve imaj
    kosulari `details.host_id` / `details.digest` uzerinden. Kaynagi olmayan (toplu) kosular yalniz yoneticiye."""
    if scope.unrestricted:
        return true()
    host_id = ScanRun.details["host_id"].astext
    digest = ScanRun.details["digest"].astext
    return or_(
        scope.repo_clause(ScanRun.repo_id),
        ScanRun.run_type.in_(CATEGORY_RUN_TYPES["host"]) & host_id.in_([str(h) for h in sorted(scope.host_ids)] or [""]),
        ScanRun.run_type.in_(CATEGORY_RUN_TYPES["image"]) & digest.in_(sorted(scope.image_digests) or [""]),
    )


def run_allowed(run: ScanRun, scope: AccessScope) -> bool:
    if scope.unrestricted:
        return True
    category = run_category(run.run_type)
    details = run.details or {}
    if category == "repo":
        return run.repo_id is not None and scope.can_repo(run.repo_id)
    if category == "host":
        return scope.can_host(details.get("host_id"))
    if category == "image":
        return scope.can_image(details.get("digest"))
    return False


def list_runs(db: DbSession, category: str = "", page: int = 1, page_size: int = 50,
              scope: AccessScope = FULL_ACCESS) -> tuple[list[dict], int]:
    run_types = CATEGORY_RUN_TYPES.get(category)
    query = select(ScanRun).where(run_scope_clause(scope))
    if run_types:
        query = query.where(ScanRun.run_type.in_(run_types))
    total = db.execute(select(func.count()).select_from(query.subquery())).scalar_one()
    runs = db.execute(
        query.order_by(ScanRun.started_at.desc()).offset((page - 1) * page_size).limit(page_size)
    ).scalars().all()
    return annotate(db, runs), total


def last_run(db: DbSession, category: str, scope: AccessScope = FULL_ACCESS) -> Optional[ScanRun]:
    run_types = CATEGORY_RUN_TYPES[category]
    return db.execute(
        select(ScanRun).where(ScanRun.run_type.in_(run_types), run_scope_clause(scope)).order_by(ScanRun.started_at.desc()).limit(1)
    ).scalar_one_or_none()
