"""V3-2: Infrastructure Security -- Overview, Images, Findings (imaj CVE'leri).
Servers sayfasi V3-3'te eklenir. Bulgunun KENDI durumu panelden degistirilmez (bkz. apply_manual_status
cagrisi altta -- bu sadece bulgu lifecycle'i icin, imaj kaydi icin degil); TEK istisna admin'in imaji
gecici olarak taramadan haric tutmasi (scan_excluded, repositories.scan_excluded ile AYNI desen).

Imaj/paket/surum/supplier alanlari GUVENILMEYEN metindir: Jinja autoescape + ayristirmada
uzunluk limitleri (adapters/trivy_image.py). Digest URL parametresi katı regex ile dogrulanir."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Form, HTTPException
from fastapi.responses import RedirectResponse
from sqlalchemy import String, cast, func, select
from sqlalchemy.orm import Session as DbSession
from starlette.requests import Request

from app.auth_service import record_audit
from app.csrf import require_csrf
from app.deps import get_db, render_page, require_admin, require_user, templates
from app.finding_export import IMAGE_FIELDS, image_rows, unified_rows, UNIFIED_FIELDS
from app.list_sort import resolve_sort
from app.routes_export import csv_response, json_response
from app.infra_queries import (
    DIGEST_RE, OPEN_STATUSES, host_counts, host_coverage, image_coverage, open_counts_by_digest, referenced_by_digest,
    running_by_digest,
)
from core.config import load_settings
from core.finding_actions import MANUAL_ALLOWED_STATUSES, StatusError, apply_manual_status
from core.models import Image, ImageFinding, ImageFindingEvent, User
from core.view_policy import image_default_view_clause

router = APIRouter()
_settings = load_settings()

_REASON_LABELS = {
    "registry_not_allowed": "Registry izinli listede değil (ops IMAGE_REGISTRY_ALLOWLIST'e ekler)",
    "not_found": "Registry'de bulunamadı",
    "unauthorized": "Yetki yok (pull-only kimlik gerekli olabilir)",
    "too_large": "Boyut limitini aşıyor",
    "too_many_layers": "Katman sayısı limiti aşıyor",
    "platform_not_found": "İstenen platform (linux/amd64) imajda yok",
    "bad_manifest": "Manifest geçersiz",
    "pull_failed": "Tekrarlanan çekim hatası",
    "transient": "Geçici ağ hatası (tekrar denenecek)",
    "insufficient_disk": "Depolama alanı yetersiz (yer açılınca denenecek)",
    "sbom_failed": "Envanter çıkarılamadı",
    "invalid_reference": "Geçersiz imaj referansı",
    "empty_or_multiline_value": "Değer boş/çok satırlı",
    "via_default_arg": "ARG varsayılanıyla çözüldü (build-arg gerçek değeri değiştirebilir)",
    "local_build": "LOCAL_BUILD: compose servisi imajı kendisi üretiyor (build:), registry'ye sorulmaz",
    "rate_limited": "Registry hız sınırı (sonraki turda denenecek)",
    "LOCAL_BUILD": "LOCAL_BUILD: imaj sunucuda üretilmiş, registry'de karşılığı yok",
    "REGISTRY_NOT_ALLOWED": "Registry izinli listede değil (hiç bağlanılmadı)",
    "REGISTRY_NOT_FOUND": "Registry'de bulunamadı",
    "REGISTRY_UNVERIFIED": "Registry manifesti çalışan imajla eşleşmedi / okunamadı",
    "PENDING_VERIFICATION": "Registry doğrulaması bekliyor",
    "NO_IMAGE_INFO": "Sunucuda imaj bilgisi okunamadı",
    "PENDING_SCAN": "Tarama bekliyor",
    "SCAN_FAILED": "Tarama başarısız (tekrar denenecek)",
    "HOST_IMAGE_SCAN_DISABLED": "Çalışan imaj taraması kapalı (HOST_IMAGE_SCAN_ENABLED)",
    "TOO_LARGE": "Boyut limitini aşıyor",
    "TOO_MANY_LAYERS": "Katman sayısı limiti aşıyor",
    "PULL_FAILED": "Tekrarlanan çekim hatası",
    "UNAUTHORIZED": "Registry yetkisi yok",
    "NOT_FOUND": "Registry'de bulunamadı",
    "PLATFORM_NOT_FOUND": "İstenen platform imajda yok",
    "BAD_MANIFEST": "Manifest geçersiz",
}


def image_reason(code: object) -> str:
    """Neden kodunu okunur metne cevirir (bilinmeyen kod ham gosterilir -- autoescape'li)."""
    text = str(code or "")
    if text.startswith("unset_variable:"):
        return f"Değişken/ARG çözülemedi: {text.split(':', 1)[1]}"
    head = text.split(":", 1)[0]
    return _REASON_LABELS.get(head, text)


templates.env.filters["image_reason"] = image_reason

_FINDING_STATUSES = ["OPEN", "IN_PROGRESS", "REOPENED", "RESOLVED", "FALSE_POSITIVE", "NOT_AFFECTED", "ACCEPTED_RISK"]
FINDINGS_PAGE_SIZE = 100


def _search_clause(term: str):
    """Paket adi / CVE kimligi / takma ad uzerinde serbest metin arama (bkz.
    app/routes_blast_radius.py ile ayni ILIKE deseni)."""
    like = f"%{term}%"
    return ImageFinding.package_name.ilike(like) | ImageFinding.canonical_vulnerability_id.ilike(like) | cast(ImageFinding.aliases, String).ilike(like)


# severity_badge (app/deps.py) ile AYNI esikler -- filtre secenekleri rozetlerle tutarli olsun.
_SEV_RANGES = {"critical": (9.0, None), "high": (7.0, 9.0), "medium": (4.0, 7.0), "low": (None, 4.0)}


def _sev_clause(sev: str):
    lo, hi = _SEV_RANGES[sev]
    clause = ImageFinding.severity_cvss_score.is_not(None)
    if lo is not None:
        clause = clause & (ImageFinding.severity_cvss_score >= lo)
    if hi is not None:
        clause = clause & (ImageFinding.severity_cvss_score < hi)
    return clause


_DETAIL_SORT_COLUMNS = {
    "package": ImageFinding.package_name, "cve": ImageFinding.canonical_vulnerability_id,
    "severity": ImageFinding.severity_cvss_score,
}
_LIST_SORT_COLUMNS = {**_DETAIL_SORT_COLUMNS, "status": ImageFinding.lifecycle_status}


@router.get("/infra")
def infra_overview(request: Request, db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    cov = image_coverage(db, _settings.host_image_scan_enabled)
    totals = db.execute(
        select(
            func.count(), func.count().filter(image_default_view_clause()), func.count().filter(ImageFinding.kev.is_(True)),
            func.count().filter(ImageFinding.fix_status == "PATCH_AVAILABLE"),
        ).where(ImageFinding.lifecycle_status.in_(OPEN_STATUSES))
    ).one()
    status_counts = dict(db.execute(select(Image.status, func.count()).group_by(Image.status)).all())
    return render_page(
        request, "infra_overview.html",
        {"cov": cov, "open_total": totals[0], "open_default": totals[1], "kev": totals[2], "patchable": totals[3],
         "status_counts": status_counts, "hcov": host_coverage(db, _settings.rhel_validated)},
        user=user,
    )


@router.get("/infra/images")
def infra_images(request: Request, db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    images = db.execute(select(Image).order_by(Image.created_at.desc()).limit(500)).scalars().all()
    digests = [i.digest for i in images]
    refs = referenced_by_digest(db, digests)
    counts = open_counts_by_digest(db)
    cov = image_coverage(db)
    return render_page(
        request, "infra_images.html",
        {"images": images, "refs": refs, "counts": counts, "repo_names": cov["repo_names"],
         "running": host_counts(running_by_digest(db, digests))},
        user=user,
    )


@router.get("/infra/images/{digest}")
def infra_image_detail(
    request: Request, digest: str, show: str = "", q: str = "", page: int = 1,
    sev: str = "", sort: str = "", dir: str = "desc",
    db: DbSession = Depends(get_db), user: User = Depends(require_user),
):
    page = max(page, 1)
    if not DIGEST_RE.match(digest):
        raise HTTPException(status_code=404, detail="imaj bulunamadi")
    image = db.get(Image, digest)
    if image is None:
        raise HTTPException(status_code=404, detail="imaj bulunamadi")
    refs = referenced_by_digest(db, [digest]).get(digest, [])
    base = select(ImageFinding).where(ImageFinding.image_digest == digest, ImageFinding.lifecycle_status.in_(OPEN_STATUSES))
    q = q.strip()
    show_all = show == "all"
    sev = sev if sev in _SEV_RANGES else ""
    hidden = 0
    if not show_all and not q and not sev:
        hidden = db.execute(select(func.count()).select_from(base.where(~image_default_view_clause()).subquery())).scalar_one()
        base = base.where(image_default_view_clause())
    if q:
        base = base.where(_search_clause(q))
    if sev:
        base = base.where(_sev_clause(sev))
    total = db.execute(select(func.count()).select_from(base.subquery())).scalar_one()
    sort, dir, order_expr = resolve_sort(_DETAIL_SORT_COLUMNS, sort, dir)
    order_by = (order_expr, ImageFinding.id) if order_expr is not None else (
        ImageFinding.kev.desc(), ImageFinding.severity_cvss_score.desc().nullslast(), ImageFinding.canonical_vulnerability_id)
    findings = db.execute(
        base.order_by(*order_by).offset((page - 1) * FINDINGS_PAGE_SIZE).limit(FINDINGS_PAGE_SIZE)
    ).scalars().all()
    cov = image_coverage(db)
    sort_qs = "&".join(p for p in (f"q={q}" if q else "", "show=all" if show_all else "", f"sev={sev}" if sev else "") if p)
    extra_qs = sort_qs + (("&" if sort_qs else "") + f"sort={sort}&dir={dir}" if sort else "")
    return render_page(
        request, "infra_image_detail.html",
        {"image": image, "refs": refs, "findings": findings, "repo_names": cov["repo_names"], "show_all": show_all,
         "running": running_by_digest(db, [digest]).get(digest, []),
         "q": q, "page": page, "page_size": FINDINGS_PAGE_SIZE, "total": total, "extra_qs": extra_qs, "sort_qs": sort_qs,
         "sev": sev, "sort": sort, "dir": dir,
         "hidden_count": hidden, "counts": open_counts_by_digest(db).get(digest, {"open": 0, "patch": 0, "no_fix": 0, "kev": 0})},
        user=user,
    )


@router.post("/infra/images/{digest}/exclude")
def exclude_image(
    digest: str, reason: str = Form(""), db: DbSession = Depends(get_db), user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    if not DIGEST_RE.match(digest):
        raise HTTPException(status_code=404, detail="imaj bulunamadi")
    image = db.get(Image, digest)
    if image is None:
        raise HTTPException(status_code=404, detail="imaj bulunamadi")
    if not reason.strip():
        raise HTTPException(status_code=400, detail="gerekce zorunlu")
    image.scan_excluded = True
    image.scan_exclude_reason = reason.strip()
    record_audit(db, user, "image_scan_excluded", "image", digest, {"reason": reason.strip()})
    return RedirectResponse(f"/infra/images/{digest}", status_code=303)


@router.post("/infra/images/{digest}/unexclude")
def unexclude_image(
    digest: str, db: DbSession = Depends(get_db), user: User = Depends(require_admin), _csrf: None = Depends(require_csrf),
):
    if not DIGEST_RE.match(digest):
        raise HTTPException(status_code=404, detail="imaj bulunamadi")
    image = db.get(Image, digest)
    if image is None:
        raise HTTPException(status_code=404, detail="imaj bulunamadi")
    image.scan_excluded = False
    image.scan_exclude_reason = None
    record_audit(db, user, "image_scan_included", "image", digest)
    return RedirectResponse(f"/infra/images/{digest}", status_code=303)


@router.get("/infra/findings")
def infra_findings(
    request: Request, status: str = "", show: str = "", q: str = "", page: int = 1,
    sev: str = "", sort: str = "", dir: str = "desc",
    db: DbSession = Depends(get_db), user: User = Depends(require_user),
):
    page = max(page, 1)
    query = select(ImageFinding)
    if status in _FINDING_STATUSES:
        query = query.where(ImageFinding.lifecycle_status == status)
    else:
        status = ""
        query = query.where(ImageFinding.lifecycle_status.in_(OPEN_STATUSES))
    q = q.strip()
    show_all = show == "all"
    sev = sev if sev in _SEV_RANGES else ""
    hidden = 0
    if not show_all and not q and not sev:
        hidden = db.execute(select(func.count()).select_from(query.where(~image_default_view_clause()).subquery())).scalar_one()
        query = query.where(image_default_view_clause())
    if q:
        query = query.where(_search_clause(q))
    if sev:
        query = query.where(_sev_clause(sev))
    total = db.execute(select(func.count()).select_from(query.subquery())).scalar_one()
    sort, dir, order_expr = resolve_sort(_LIST_SORT_COLUMNS, sort, dir)
    order_by = (order_expr, ImageFinding.id) if order_expr is not None else (
        ImageFinding.kev.desc(), ImageFinding.severity_cvss_score.desc().nullslast(), ImageFinding.first_seen_at.desc())
    findings = db.execute(
        query.order_by(*order_by).offset((page - 1) * FINDINGS_PAGE_SIZE).limit(FINDINGS_PAGE_SIZE)
    ).scalars().all()
    digests = list({f.image_digest for f in findings})
    refs = referenced_by_digest(db, digests)
    cov = image_coverage(db)
    sort_qs = "&".join(p for p in (
        f"status={status}" if status else "", f"q={q}" if q else "", "show=all" if show_all else "", f"sev={sev}" if sev else "") if p)
    extra_qs = sort_qs + (("&" if sort_qs else "") + f"sort={sort}&dir={dir}" if sort else "")
    return render_page(
        request, "infra_findings.html",
        {"findings": findings, "refs": refs, "repo_names": cov["repo_names"], "status_filter": status,
         "running": running_by_digest(db, digests),
         "statuses": _FINDING_STATUSES, "show_all": show_all, "hidden_count": hidden,
         "q": q, "page": page, "page_size": FINDINGS_PAGE_SIZE, "total": total, "extra_qs": extra_qs, "sort_qs": sort_qs,
         "sev": sev, "sort": sort, "dir": dir},
        user=user,
    )


@router.get("/infra/findings/export.csv")
def export_image_findings_csv(status: str = "", db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    return csv_response(IMAGE_FIELDS, image_rows(db, status), "image_findings.csv")


@router.get("/infra/findings/export.json")
def export_image_findings_json(status: str = "", db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    return json_response(image_rows(db, status), "image_findings.json")


@router.get("/infra/all-findings/export.csv")
def export_all_findings_csv(
    status: str = "", source_type: str = "", db: DbSession = Depends(get_db), user: User = Depends(require_user)
):
    return csv_response(UNIFIED_FIELDS, unified_rows(db, status, source_type), "all_findings.csv")


@router.get("/infra/all-findings/export.json")
def export_all_findings_json(
    status: str = "", source_type: str = "", db: DbSession = Depends(get_db), user: User = Depends(require_user)
):
    return json_response(unified_rows(db, status, source_type), "all_findings.json")


@router.get("/infra/findings/{finding_id}")
def infra_finding_detail(request: Request, finding_id: int, db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    finding = db.get(ImageFinding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="bulgu bulunamadi")
    events = db.execute(
        select(ImageFindingEvent).where(ImageFindingEvent.finding_id == finding_id).order_by(ImageFindingEvent.created_at.desc())
    ).scalars().all()
    refs = referenced_by_digest(db, [finding.image_digest]).get(finding.image_digest, [])
    cov = image_coverage(db)
    return render_page(
        request, "infra_finding_detail.html",
        {"finding": finding, "events": events, "refs": refs, "repo_names": cov["repo_names"],
         "running": running_by_digest(db, [finding.image_digest]).get(finding.image_digest, []),
         "manual_statuses": sorted(MANUAL_ALLOWED_STATUSES)},
        user=user,
    )


@router.post("/infra/findings/{finding_id}/status")
def update_image_finding_status(
    finding_id: int, new_status: str = Form(""), reason: str = Form(""), db: DbSession = Depends(get_db),
    user: User = Depends(require_admin), _csrf: None = Depends(require_csrf),
):
    finding = db.get(ImageFinding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="bulgu bulunamadi")
    try:
        old, new, cleaned = apply_manual_status(db, finding, ImageFindingEvent, new_status, user.username, reason)
    except StatusError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    record_audit(db, user, "finding_status_changed", "image_finding", str(finding.id),
                 {"from": old, "to": new, "reason": cleaned})
    return RedirectResponse(f"/infra/findings/{finding_id}", status_code=303)
