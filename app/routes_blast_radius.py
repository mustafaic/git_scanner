"""A2 Blast radius (master_prompt.md 6): bir CVE/GHSA/OSV kimligi veya paket
adi girilince etkilenen TUM repolari listeler. Salt-okunur agregasyon
sorgusu -- yeni tablo gerektirmez.

NOT (2026-11-11, kullanici karari): Bu modul onceden "A1 Aksiyon gruplari"
(`/action-groups`, fix-once-close-many + komut ipucu) sayfasini da
barindiriyordu; o sayfa TAMAMEN KALDIRILDI (dosya adi da bu yuzden
routes_actions.py -> routes_blast_radius.py olarak degisti). Komut ipucu
uretimi (core/lockfile_parser.build_install_hint ve ekosistem ad/surum
grameri dogrulamasi) da birlikte kaldirildi -- bkz. docs/THREAT_MODEL.md
madde 1: artik panel HICBIR yerde kopyala-yapistir komut ipucu uretmiyor,
dolayisiyla o saldiri yuzeyi tamamen ortadan kalkti."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import String, cast, select
from sqlalchemy.orm import Session as DbSession
from starlette.requests import Request

from app.deps import get_db, render_page, require_user
from app.infra_queries import referenced_by_digest, running_by_digest
from app.inventory_search import search_inventory
from core.access import scope_for_user
from core.models import Finding, Host, HostFinding, ImageFinding, Repository, User

router = APIRouter()


@router.get("/blast-radius")
def blast_radius(
    request: Request, q: str = "", db: DbSession = Depends(get_db), user: User = Depends(require_user)
):
    scope = scope_for_user(db, user)
    results = []
    if q.strip():
        term = f"%{q.strip()}%"
        rows = db.execute(
            select(Finding, Repository.full_name)
            .join(Repository, Repository.github_repo_id == Finding.repo_id, isouter=True)
            .where(
                Finding.canonical_vulnerability_id.ilike(term)
                | Finding.package_name.ilike(term)
                | cast(Finding.aliases, String).ilike(term),
                scope.clause(Finding),
            )
            .order_by(Finding.lifecycle_status, Finding.repo_id)
            .limit(500)
        ).all()
        results = [{"finding": f, "repo_name": name or f.repo_id} for f, name in rows]

    affected_repo_count = len({r["finding"].repo_id for r in results})

    # V3-2: ayni arama imaj bulgularini da kapsar; her imaj bulgusu, o digest'i kullanan repolara baglanir.
    image_results = []
    image_repo_ids = set()
    image_host_ids = set()
    if q.strip():
        term = f"%{q.strip()}%"
        img_rows = db.execute(
            select(ImageFinding).where(
                ImageFinding.canonical_vulnerability_id.ilike(term)
                | ImageFinding.package_name.ilike(term)
                | cast(ImageFinding.aliases, String).ilike(term),
                scope.clause(ImageFinding),
            ).order_by(ImageFinding.lifecycle_status, ImageFinding.image_digest).limit(500)
        ).scalars().all()
        digests = list({f.image_digest for f in img_rows})
        refs = referenced_by_digest(db, digests, scope)
        running = running_by_digest(db, digests, scope)
        for f in img_rows:
            rs = refs.get(f.image_digest, [])
            hosts = sorted({(h.id, h.hostname) for _, h in running.get(f.image_digest, [])}, key=lambda x: x[1])
            image_repo_ids |= {r.repo_id for r in rs}
            image_host_ids |= {host_id for host_id, _ in hosts}
            image_results.append({"finding": f, "refs": rs, "hosts": hosts})
    image_repo_names = {
        r.github_repo_id: r.full_name
        for r in db.execute(select(Repository).where(Repository.github_repo_id.in_(list(image_repo_ids)))).scalars()
    } if image_repo_ids else {}
    # V3-3: sunucu bulgulari (repo + imaj + host UCU BIRDEN)
    host_results = []
    if q.strip():
        term = f"%{q.strip()}%"
        for f, h in db.execute(
            select(HostFinding, Host).join(Host, Host.id == HostFinding.host_id, isouter=True).where(
                HostFinding.canonical_vulnerability_id.ilike(term) | HostFinding.package_name.ilike(term)
                | cast(HostFinding.aliases, String).ilike(term)
                | cast(HostFinding.binary_packages, String).ilike(term),
                scope.clause(HostFinding),
            ).order_by(HostFinding.lifecycle_status, HostFinding.host_id).limit(500)
        ).all():
            host_results.append({"finding": f, "host": h})
    inventory = search_inventory(db, q, scope)
    inventory_names = {}
    if inventory and inventory["images"]:
        digests = list({r["digest"] for r in inventory["images"]})
        running_inventory = running_by_digest(db, digests, scope)
        inventory_names = {d: sorted({h.hostname for _, h in running_inventory.get(d, [])}) for d in digests}
    return render_page(
        request, "blast_radius.html",
        {"inventory": inventory, "inventory_image_hosts": inventory_names, "q": q, "results": results, "affected_repo_count": affected_repo_count, "host_results": host_results,
         "affected_host_count": len({r["finding"].host_id for r in host_results}),
         "image_results": image_results, "image_repo_names": image_repo_names,
         "image_affected_repo_count": len(image_repo_ids), "image_affected_host_count": len(image_host_ids)},
        user=user,
    )
