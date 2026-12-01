"""A3 Coverage ve saglik paneli (master_prompt.md 6): taranmayan/lockfile'siz
repolar, PARTIAL/basarisiz taramalar, gecikmis tetikleyiciler, "N gundur
dogrulanmadi" repolar, arsiv/fork bilgisi, bilinen kor noktalar.

NOT (bilinen sinirlama, LIMITATIONS.md'ye tasinacak): "lockfile'siz repo"
sinyali, en son extraction scan_run'inin `details.files` listesinin BOS
olmasidir (orchestrator/extraction.py) -- bu, "repo'da hic lockfile yok"
ile "repo'nun hic bagimliligi yok" durumlarini AYIRT ETMEZ."""

from __future__ import annotations

import datetime as dt

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession
from starlette.requests import Request

from app.deps import get_db, get_repo_names, render_page, require_user
from app.infra_queries import host_coverage, image_coverage
from core.config import load_settings
from core.config import Settings
from core.models import DEFAULT_REF, AdvisoryMirrorSync, Repository, ScanRun, ScanTrigger, User
from core.owners import list_unowned_repo_ids

router = APIRouter()
_settings = load_settings()

STALE_DAYS_THRESHOLD = 7
STALE_TRIGGER_MINUTES = 30
UNMATCHED_LOOKBACK_DAYS = 7

BLIND_SPOT_LABELS = {
    "vendored": "Vendored/commit'lenmiş kütüphane dizinleri (taranmaz)",
    "minified": "Minified JS/CSS (gömülü kütüphane olabilir, taranmaz)",
    "submodule": "Git submodule'ler (içeriği bu repoda taranmaz)",
    "unrecognized_manifest": "Tanınmayan manifest/lockfile türleri",
    "manifest_without_lockfile": "Lockfile'ı olmayan manifest'ler",
    "git_url_dependency": "Git/URL/yerel bağımlılıklar (advisory eşleşmesi yapılamaz)",
    "unpinned_requirement": "requirements.txt'te sürümü sabitlenmemiş satırlar",
    "manifest_spec_unparsed": "package.json'da sürüm aralığı olmayan şartnameler (dist-tag/git/URL/workspace) — aralık eşleşmesi yapılamaz",
}


@router.get("/coverage")
def coverage(request: Request, db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    latest_ids_subq = (
        select(ScanRun.repo_id, func.max(ScanRun.id).label("max_id"))
        .where(ScanRun.run_type == "extraction", ScanRun.repo_id.is_not(None), ScanRun.ref == DEFAULT_REF)
        .group_by(ScanRun.repo_id)
        .subquery()
    )
    latest_runs = db.execute(
        select(ScanRun).join(latest_ids_subq, ScanRun.id == latest_ids_subq.c.max_id)
    ).scalars().all()

    repos = db.execute(select(Repository)).scalars().all()
    repo_by_id = {r.github_repo_id: r for r in repos}
    latest_by_repo = {r.repo_id: r for r in latest_runs}

    now = dt.datetime.now(dt.timezone.utc)

    lockfile_less = []
    partial_or_failed = []
    stale = []
    for run in latest_runs:
        files = (run.details or {}).get("files") or []
        if not files:
            lockfile_less.append(run)
        if run.status in ("partial", "failed", "needs_review"):
            partial_or_failed.append(run)
        reference_time = run.finished_at or run.started_at
        if reference_time and (now - reference_time).days >= STALE_DAYS_THRESHOLD:
            stale.append((run, (now - reference_time).days))

    never_scanned = [r for r in repos if r.is_active and r.github_repo_id not in latest_by_repo]

    stale_trigger_cutoff = now - dt.timedelta(minutes=STALE_TRIGGER_MINUTES)
    lagging_triggers = db.execute(
        select(ScanTrigger)
        .where(ScanTrigger.consumed_at.is_(None), ScanTrigger.created_at < stale_trigger_cutoff)
        .order_by(ScanTrigger.created_at)
        .limit(200)
    ).scalars().all()

    archived_or_fork = [r for r in repos if r.archived or r.fork]

    # A5 "sahipsiz" listesi (master_prompt.md 6) -- is_active repolarla sinirli,
    # arsiv/fork repolar icin sahip beklenmez (coverage gurultusu olmasin).
    unowned_ids = set(list_unowned_repo_ids(db))
    unowned_active = [r for r in repos if r.is_active and not r.archived and not r.fork and r.github_repo_id in unowned_ids]

    repo_ids = {run.repo_id for run in (lockfile_less + partial_or_failed)} | {r.github_repo_id for r in never_scanned}
    repo_ids |= {t.repo_id for t in lagging_triggers} | {r.github_repo_id for r in archived_or_fork}
    repo_ids |= {r.github_repo_id for r in unowned_active}
    # R5 kor nokta envanteri (son extraction'lardan): kategori -> toplam + repo bazli.
    blind_spots = {}
    for run in latest_runs:
        for category, info in ((run.details or {}).get("blind_spots") or {}).items():
            bucket = blind_spots.setdefault(category, {"total": 0, "repos": []})
            bucket["total"] += int(info.get("count", 0))
            bucket["repos"].append({"repo_id": run.repo_id, "count": int(info.get("count", 0)), "samples": info.get("samples", [])})
    for bucket in blind_spots.values():
        bucket["repos"].sort(key=lambda r: -r["count"])
    repo_ids |= {r["repo_id"] for b in blind_spots.values() for r in b["repos"]}

    # B2 guvenlik agi: OSV'nin zafiyetli bildirdigi ama envanterde karsiligi bulunamayan paketler.
    unmatched_cutoff = now - dt.timedelta(days=UNMATCHED_LOOKBACK_DAYS)
    unmatched_runs = [
        r for r in db.execute(
            select(ScanRun).where(ScanRun.run_type.in_(["immediate_match", "daily_match"]), ScanRun.started_at >= unmatched_cutoff)
            .order_by(ScanRun.id.desc()).limit(500)
        ).scalars().all()
        if (r.details or {}).get("unmatched_vulnerable_packages")
    ][:50]
    repo_ids |= {r.repo_id for r in unmatched_runs if r.repo_id is not None}

    # B3: advisory kaynagi tazeligi (OSV ekosistemleri + KEV + EPSS), bayat olan isaretli.
    max_age = Settings.model_fields["advisory_max_age_seconds"].default
    source_rows = db.execute(
        select(AdvisoryMirrorSync.source, func.max(AdvisoryMirrorSync.synced_at))
        .where(AdvisoryMirrorSync.succeeded.is_(True)).group_by(AdvisoryMirrorSync.source).order_by(AdvisoryMirrorSync.source)
    ).all()
    advisory_sources = [
        {"source": r[0], "age_hours": round((now - r[1]).total_seconds() / 3600, 1), "stale": (now - r[1]).total_seconds() > max_age}
        for r in source_rows
    ]
    repo_names = get_repo_names(db, list(repo_ids))

    return render_page(
        request, "coverage.html",
        {
            "lockfile_less": lockfile_less, "partial_or_failed": partial_or_failed,
            "stale": stale, "never_scanned": never_scanned, "lagging_triggers": lagging_triggers,
            "archived_or_fork": archived_or_fork, "unowned_active": unowned_active, "repo_names": repo_names,
            "stale_days_threshold": STALE_DAYS_THRESHOLD, "stale_trigger_minutes": STALE_TRIGGER_MINUTES,
            "blind_spots": blind_spots, "blind_spot_labels": BLIND_SPOT_LABELS, "unmatched_runs": unmatched_runs,
            "advisory_sources": advisory_sources, "advisory_max_age_hours": max_age // 3600,
            "img": image_coverage(db, _settings.host_image_scan_enabled), "hcov": host_coverage(db, _settings.rhel_validated),
        },
        user=user,
    )
