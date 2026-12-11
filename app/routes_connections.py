"""GitHub baglantilari (2026-12-11): tek token'la cok repo eklemek (kullanici karari: "hem liste hem tum org").

Bir baglanti = TEK token + kapsam:
  * 'discover': token'in gordugu repolar listelenir (istenirse org filtresiyle), admin taranacaklari secer;
                sonradan acilan repolar istenirse kendiliginden eklenir (`auto_add_new`).
  * 'list'    : admin 'owner/repo' listesini yapistirir; yalniz onlar eklenir.
Panel GitHub'a HIC baglanmaz (bkz. app/routes_repos.py basi): token sifrelenip `github_connections`'a yazilir;
dogrulama, repo listesi ve secilen repolarin `repositories`e yazilmasi orchestrator'dadir
(orchestrator/connections.py). Tum islemler yalniz admin, CSRF'li ve denetim kaydina yazilir; token DEGERI
hicbir yere (audit, log, sayfa) yazilmaz."""

from __future__ import annotations

import datetime as dt
from typing import Dict, List, Optional

from fastapi import APIRouter, Depends, Form, HTTPException
from fastapi.responses import RedirectResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession
from starlette.requests import Request

from app.auth_service import record_audit
from app.csrf import require_csrf
from app.deps import get_db, render_page, require_admin
from app.i18n import N_, gettext as _
from app.routes_repos import _repo_token_fernet_key, _repositories_context
from core.backup_crypto import encrypt_bytes
from core.github_connections import (
    MAX_LISTED_REPOS, MODE_DISCOVER, MODE_LIST, MODES, NAME_MAX, STATE_GONE, STATE_NOT_FOUND, STATE_PENDING,
    STATE_VISIBLE, STATUS_ACTIVE, STATUS_PREVIEW, connection_busy, expires_soon, owner_of, parse_owner_filter,
    parse_repo_list,
)
from core.models import GithubConnection, GithubConnectionRepo, Repository, User

router = APIRouter()

# Detay sayfasina yonlendirmedeki ?done=... -> bildirim metni.
_DONE_MESSAGES = {
    "created": N_("Bağlantı kaydedildi. Token GitHub'a karşı doğrulanıyor ve repo listesi çıkarılıyor; bu sayfa kendini yeniler."),
    "selection": N_("Seçim kaydedildi. Seçilen repolar bir dakika içinde eklenir ve ilk taramaları başlar; seçimden çıkarılanlar pasife alınır (bulguları silinmez)."),
    "repos": N_("Repolar listeye eklendi. Erişim kontrolü bir dakika içinde yapılır."),
    "settings": N_("Bağlantı ayarları kaydedildi."),
    "token": N_("Yeni token kaydedildi ve doğrulanıyor."),
    "sync": N_("Senkronizasyon istendi: repo listesi bir dakika içinde yenilenir."),
}


def _clean_name(raw: str) -> str:
    return " ".join((raw or "").split())[:NAME_MAX]


def _name_taken(db: DbSession, name: str, exclude_id: Optional[int] = None) -> bool:
    query = select(GithubConnection.id).where(func.lower(GithubConnection.name) == name.lower())
    if exclude_id is not None:
        query = query.where(GithubConnection.id != exclude_id)
    return db.execute(query.limit(1)).first() is not None


def _invalid_list_error(invalid: List[str]) -> str:
    shown = ", ".join(invalid[:5]) + (" ..." if len(invalid) > 5 else "")
    return _("Şu satırlar 'owner/repo' ya da GitHub repo adresi değil: {items}").format(items=shown)


def _get_or_404(db: DbSession, conn_id: int) -> GithubConnection:
    conn = db.get(GithubConnection, conn_id)
    if conn is None:
        raise HTTPException(status_code=404, detail="baglanti bulunamadi")
    return conn


def _request_sync(conn: GithubConnection) -> None:
    conn.sync_requested_at = dt.datetime.now(dt.timezone.utc)


def _detail_context(db: DbSession, conn: GithubConnection) -> dict:
    rows = db.execute(
        select(GithubConnectionRepo).where(GithubConnectionRepo.connection_id == conn.id)
    ).scalars().all()
    rows = sorted(rows, key=lambda r: (owner_of(r.full_name).lower(), r.full_name.lower()))
    repo_ids = [r.github_repo_id for r in rows if r.github_repo_id is not None]
    existing = {
        repo.github_repo_id: repo for repo in db.execute(
            select(Repository).where(Repository.github_repo_id.in_(repo_ids))
        ).scalars().all()
    } if repo_ids else {}
    other_ids = {r.connection_id for r in existing.values() if r.connection_id not in (None, conn.id)}
    other_names = dict(db.execute(
        select(GithubConnection.id, GithubConnection.name).where(GithubConnection.id.in_(other_ids))
    ).all()) if other_ids else {}
    groups: Dict[str, list] = {}
    for row in rows:
        repo = existing.get(row.github_repo_id) if row.github_repo_id is not None else None
        note = None
        if repo is not None and repo.discovered_via == "github_app":
            note = "app"
        elif repo is not None and repo.connection_id not in (None, conn.id):
            note = "other"
        groups.setdefault(owner_of(row.full_name), []).append({
            "row": row, "note": note,
            "other_name": other_names.get(repo.connection_id) if note == "other" else None,
            "scanning": repo is not None and repo.discovered_via == "connection" and repo.connection_id == conn.id
                        and repo.is_active,
        })
    now = dt.datetime.now(dt.timezone.utc)
    counts = {state: sum(1 for r in rows if r.state == state)
              for state in (STATE_PENDING, STATE_VISIBLE, STATE_GONE, STATE_NOT_FOUND)}
    busy = connection_busy(conn)
    return {
        "conn": conn,
        "groups": sorted(groups.items(), key=lambda item: item[0].lower()),
        "row_count": len(rows),
        "selected_count": sum(1 for r in rows if r.selected),
        "scanning_count": sum(1 for items in groups.values() for i in items if i["scanning"]),
        "counts": counts,
        "busy": busy,
        "expired": conn.token_expires_at is not None and conn.token_expires_at <= now,
        "expiring": expires_soon(conn.token_expires_at, now),
        "repo_token_crypto_ready": _repo_token_fernet_key() is not None,
        "auto_refresh": busy,
        "MODE_LIST": MODE_LIST, "STATUS_PREVIEW": STATUS_PREVIEW,
    }


def _detail_page(request: Request, db: DbSession, user: User, conn: GithubConnection, *, status_code: int = 200,
                 **extra):
    return render_page(request, "repo_connection.html", {**_detail_context(db, conn), **extra}, user=user,
                       status_code=status_code)


@router.post("/repositories/connections")
def create_connection(
    request: Request,
    name: str = Form(""),
    token: str = Form(""),
    mode: str = Form(MODE_DISCOVER),
    repo_list: str = Form(""),
    owner_filter: str = Form(""),
    auto_add_new: bool = Form(False),
    skip_archived: bool = Form(False),
    skip_forks: bool = Form(False),
    db: DbSession = Depends(get_db),
    user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Panel token'i yalniz sifreleyip kaydeder; dogrulama ve repo listesi orchestrator'in bir sonraki baglanti
    turunda (~15 sn) yapilir. Hata olursa form degerleri korunur (token haric -- bir daha ekrana basilmaz)."""
    clean_name = _clean_name(name)
    token = token.strip()
    form = {"name": clean_name, "mode": mode, "repo_list": repo_list, "owner_filter": owner_filter,
            "auto_add_new": auto_add_new, "skip_archived": skip_archived, "skip_forks": skip_forks}
    listed: List[str] = []
    error: Optional[str] = None
    key = _repo_token_fernet_key()
    if not clean_name:
        error = _("Bağlantıya bir ad verin (ör. organizasyonun adı).")
    elif _name_taken(db, clean_name):
        error = _("Bu adla bir bağlantı zaten var.")
    elif not token:
        error = _("GitHub token zorunlu.")
    elif mode not in MODES:
        error = _("Geçersiz ekleme yöntemi.")
    elif key is None:
        error = _("Sunucuda REPO_TOKEN_ENCRYPTION_KEY_PATH yapılandırılmamış -- deploy/secrets/README.md'ye bakın.")
    elif mode == MODE_LIST:
        listed, invalid = parse_repo_list(repo_list)
        if invalid:
            error = _invalid_list_error(invalid)
        elif not listed:
            error = _("Eklenecek en az bir repo yazın (her satıra bir 'owner/repo').")
        elif len(listed) > MAX_LISTED_REPOS:
            error = _("Tek seferde en fazla {n} repo eklenebilir.").format(n=MAX_LISTED_REPOS)
    if error:
        context = {**_repositories_context(db, user), "connection_error": error, "connection_form": form}
        return render_page(request, "repositories.html", context, user=user, status_code=400)

    conn = GithubConnection(
        name=clean_name,
        encrypted_token=encrypt_bytes(token.encode("utf-8"), key).decode("ascii"),
        mode=mode,
        owner_filter=", ".join(sorted(parse_owner_filter(owner_filter))) or None if mode == MODE_DISCOVER else None,
        auto_add_new=auto_add_new, skip_archived=skip_archived, skip_forks=skip_forks,
        status="pending", created_by_user_id=user.id,
    )
    db.add(conn)
    db.flush()
    for full_name in listed:
        db.add(GithubConnectionRepo(connection_id=conn.id, full_name=full_name, selected=True, state=STATE_PENDING))
    # Token DEGERI denetim kaydina yazilmaz (docs/THREAT_MODEL.md).
    record_audit(db, user, "github_connection_created", "github_connection", str(conn.id),
                 {"name": clean_name, "mode": mode, "listed": len(listed)})
    return RedirectResponse(f"/repositories/connections/{conn.id}?done=created", status_code=303)


@router.get("/repositories/connections/{conn_id}")
def connection_detail(request: Request, conn_id: int, done: str = "", db: DbSession = Depends(get_db),
                      user: User = Depends(require_admin)):
    conn = _get_or_404(db, conn_id)
    message = _DONE_MESSAGES.get(done)
    return _detail_page(request, db, user, conn, flash_ok=_(message) if message else None)


@router.post("/repositories/connections/{conn_id}/selection")
def save_selection(
    conn_id: int,
    selected: List[int] = Form([]),
    db: DbSession = Depends(get_db),
    user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Tam liste: isaretli olmayan satir secimden cikar (repo pasif olur, bulgulari silinmez). Onizlemedeki
    baglanti bu kayitla etkinlesir."""
    conn = _get_or_404(db, conn_id)
    wanted = set(selected)
    rows = db.execute(
        select(GithubConnectionRepo).where(GithubConnectionRepo.connection_id == conn.id)
    ).scalars().all()
    added = removed = 0
    for row in rows:
        new = row.id in wanted
        if new != row.selected:
            added += new
            removed += not new
        row.selected = new
    first_activation = conn.status == STATUS_PREVIEW
    if first_activation:
        conn.status = STATUS_ACTIVE
    _request_sync(conn)
    record_audit(db, user, "github_connection_selection_saved", "github_connection", str(conn.id), {
        "name": conn.name, "selected": sum(1 for r in rows if r.selected), "added": added, "removed": removed,
        "activated": first_activation,
    })
    return RedirectResponse(f"/repositories/connections/{conn.id}?done=selection", status_code=303)


@router.post("/repositories/connections/{conn_id}/repos")
def add_listed_repos(
    request: Request,
    conn_id: int,
    repo_list: str = Form(""),
    db: DbSession = Depends(get_db),
    user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """'list' modundaki baglantiya repo eklemek. Zaten listede olan (harf farki dahil) tekrar eklenmez."""
    conn = _get_or_404(db, conn_id)
    if conn.mode != MODE_LIST:
        raise HTTPException(status_code=400, detail="yalniz liste modundaki baglantiya repo yazilir")
    listed, invalid = parse_repo_list(repo_list)
    existing = {name.lower() for name in db.execute(
        select(GithubConnectionRepo.full_name).where(GithubConnectionRepo.connection_id == conn.id)
    ).scalars().all()}
    new = [name for name in listed if name.lower() not in existing]
    error = None
    if invalid:
        error = _invalid_list_error(invalid)
    elif not new:
        error = _("Yeni bir repo yok: yazdıklarınız zaten listede.") if listed else _(
            "Eklenecek en az bir repo yazın (her satıra bir 'owner/repo').")
    elif len(existing) + len(new) > MAX_LISTED_REPOS:
        error = _("Bir bağlantıda en fazla {n} repo olabilir.").format(n=MAX_LISTED_REPOS)
    if error:
        return _detail_page(request, db, user, conn, status_code=400, error=error, repo_list=repo_list)
    for full_name in new:
        db.add(GithubConnectionRepo(connection_id=conn.id, full_name=full_name, selected=True, state=STATE_PENDING))
    _request_sync(conn)
    record_audit(db, user, "github_connection_repos_added", "github_connection", str(conn.id),
                 {"name": conn.name, "repos": new[:50], "count": len(new)})
    return RedirectResponse(f"/repositories/connections/{conn.id}?done=repos", status_code=303)


@router.post("/repositories/connections/{conn_id}/settings")
def update_connection_settings(
    request: Request,
    conn_id: int,
    name: str = Form(""),
    owner_filter: str = Form(""),
    auto_add_new: bool = Form(False),
    skip_archived: bool = Form(False),
    skip_forks: bool = Form(False),
    db: DbSession = Depends(get_db),
    user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    conn = _get_or_404(db, conn_id)
    clean_name = _clean_name(name)
    if not clean_name:
        return _detail_page(request, db, user, conn, status_code=400, error=_("Bağlantıya bir ad verin (ör. organizasyonun adı)."))
    if _name_taken(db, clean_name, exclude_id=conn.id):
        return _detail_page(request, db, user, conn, status_code=400, error=_("Bu adla bir bağlantı zaten var."))
    new_filter = (", ".join(sorted(parse_owner_filter(owner_filter))) or None) if conn.mode == MODE_DISCOVER else None
    filter_changed = new_filter != conn.owner_filter
    conn.name = clean_name
    conn.owner_filter = new_filter
    conn.auto_add_new, conn.skip_archived, conn.skip_forks = auto_add_new, skip_archived, skip_forks
    if filter_changed:
        _request_sync(conn)
    record_audit(db, user, "github_connection_updated", "github_connection", str(conn.id), {
        "name": clean_name, "owner_filter": new_filter, "auto_add_new": auto_add_new,
        "skip_archived": skip_archived, "skip_forks": skip_forks,
    })
    return RedirectResponse(f"/repositories/connections/{conn.id}?done=settings", status_code=303)


@router.post("/repositories/connections/{conn_id}/token")
def replace_connection_token(
    request: Request,
    conn_id: int,
    token: str = Form(""),
    db: DbSession = Depends(get_db),
    user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Suresi dolan / iptal edilen token'i yenilemek: repolar ve secim aynen kalir."""
    conn = _get_or_404(db, conn_id)
    token = token.strip()
    key = _repo_token_fernet_key()
    error = None
    if not token:
        error = _("GitHub token zorunlu.")
    elif key is None:
        error = _("Sunucuda REPO_TOKEN_ENCRYPTION_KEY_PATH yapılandırılmamış -- deploy/secrets/README.md'ye bakın.")
    if error:
        return _detail_page(request, db, user, conn, status_code=400, error=error)
    conn.encrypted_token = encrypt_bytes(token.encode("utf-8"), key).decode("ascii")
    conn.token_login = None
    conn.token_expires_at = None
    _request_sync(conn)
    record_audit(db, user, "github_connection_token_replaced", "github_connection", str(conn.id), {"name": conn.name})
    return RedirectResponse(f"/repositories/connections/{conn.id}?done=token", status_code=303)


@router.post("/repositories/connections/{conn_id}/sync")
def request_connection_sync(
    conn_id: int,
    next: str = Form(""),
    db: DbSession = Depends(get_db),
    user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    conn = _get_or_404(db, conn_id)
    _request_sync(conn)
    record_audit(db, user, "github_connection_sync_requested", "github_connection", str(conn.id), {"name": conn.name})
    if next == "list":
        return RedirectResponse("/repositories", status_code=303)
    return RedirectResponse(f"/repositories/connections/{conn.id}?done=sync", status_code=303)


@router.post("/repositories/connections/{conn_id}/delete")
def delete_connection(
    conn_id: int,
    db: DbSession = Depends(get_db),
    user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Baglanti ve token silinir; bu baglantiyla eklenen repolar PASIF olur (bulgulari ve gecmisi silinmez).
    Ayni repolar baska bir baglantiyla yeniden secilirse kaldigi yerden devam eder."""
    conn = _get_or_404(db, conn_id)
    repos = db.execute(
        select(Repository).where(Repository.connection_id == conn.id, Repository.discovered_via == "connection")
    ).scalars().all()
    for repo in repos:
        repo.is_active = False
        repo.connection_id = None
    record_audit(db, user, "github_connection_deleted", "github_connection", str(conn.id),
                 {"name": conn.name, "deactivated_repos": len(repos)})
    db.delete(conn)
    return RedirectResponse("/repositories", status_code=303)
