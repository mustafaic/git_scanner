"""GitHub baglantilari (2026-12-11): token dogrulama, repo listesi senkronu, secilen repolarin `repositories`e
yazilmasi ve bagli repolarin toplu degisim kontrolu.

Akis (panel yalniz DB'ye yazar, GitHub'a hic baglanmaz -- bkz. app/routes_connections.py):
  1. Admin token + kapsam girer -> `github_connections` (status='pending').
  2. Bu modul token'i dogrular (`GET /user`: kim, ne zaman doluyor), repo listesini cikarir:
       'discover' -> `GET /user/repos` (token'in gordugu her sey; istenirse org filtresi)
       'list'     -> listedeki her repo icin `GET /repos/{owner}/{repo}`
     ve `github_connection_repos`'u gunceller. Ilk 'discover' senkronundan sonra status='preview': admin secer.
  3. status='active' iken secili + gorunen repolar `repositories`e yazilir (discovered_via='connection'), ilk
     taramalari kuyruga girer; secimden cikan ya da token'in artik goremedigi repo PASIF olur (silinmez, bulgulari
     kalir). GitHub App'in zaten taradigi repoya ve baska bir baglantinin reposuna dokunulmaz; eski tekil token'la
     eklenmis repo ise baglantiya tasinir (token'i artik baglantidan gelir).
Token hicbir zaman loglanmaz (core.logging_setup.register_secret)."""

from __future__ import annotations

import datetime as dt
import logging
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from core.backup_crypto import InvalidToken, decrypt_bytes
from core.github_connections import (
    MODE_DISCOVER, MODE_LIST, STATE_GONE, STATE_NOT_FOUND, STATE_VISIBLE, STATUS_ACTIVE, STATUS_ERROR,
    STATUS_PENDING, STATUS_PREVIEW, default_selected, parse_owner_filter, parse_token_expiration,
)
from core.logging_setup import register_secret
from core.models import GithubConnection, GithubConnectionRepo, Repository, RepoCredential
from orchestrator.github_auth import API_VERSION_HEADER, StaticTokenAuth
from orchestrator.jobs import build_idempotency_key, enqueue_job

LOG = logging.getLogger(__name__)

MAX_PAGES = 50  # 100'luk sayfa -> en fazla 5000 repo listelenir
POLL_CHUNK_SIZE = 50  # GraphQL toplu HEAD sorgusunda tek istekteki repo sayisi


def _headers(token: str) -> Dict[str, str]:
    return {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": API_VERSION_HEADER,
    }


def github_error_message(exc: Exception) -> str:
    """Panelde gosterilecek anlasilir metin (ham exception degil). app/locale/en.json'da karsiliklari var."""
    if isinstance(exc, httpx.HTTPStatusError):
        status = exc.response.status_code
        if status == 401:
            return "Token geçersiz, iptal edilmiş ya da süresi dolmuş."
        if status == 403:
            return ("Token'ın bu işleme yetkisi yok: fine-grained token'da Contents ve Metadata okuma izni, classic "
                    "token'da repo yetkisi gerekir. Organizasyon SSO kullanıyorsa token SSO için yetkilendirilmeli.")
        if status == 404:
            return "Repo bulunamadı ya da token bu repoyu göremiyor."
        return f"GitHub beklenmeyen bir hata döndü (HTTP {status})."
    if isinstance(exc, httpx.HTTPError):
        return "GitHub'a bağlanılamadı (ağ hatası) -- bir sonraki turda yeniden denenecek."
    return "Beklenmeyen bir hata oluştu, sunucu loglarına bakın."


def connection_token(conn: GithubConnection, key: bytes) -> str:
    """Raises InvalidToken (anahtar degismis)."""
    token = decrypt_bytes(conn.encrypted_token.encode("ascii"), key).decode("utf-8")
    register_secret(token)
    return token


def connection_auth(conn: GithubConnection, key: bytes) -> StaticTokenAuth:
    return StaticTokenAuth(connection_token(conn, key))


@contextmanager
def _http(client: Optional[httpx.Client]) -> Iterator[httpx.Client]:
    """Verilen istemciyi kullanir (senkron boyunca tek baglanti havuzu); yoksa kisa omurlu bir tane acar."""
    if client is not None:
        yield client
        return
    with httpx.Client(timeout=30.0) as own:
        yield own


def fetch_token_info(api_base_url: str, token: str,
                     client: Optional[httpx.Client] = None) -> Tuple[Optional[str], Optional[dt.datetime]]:
    with _http(client) as http:
        response = http.get(f"{api_base_url.rstrip('/')}/user", headers=_headers(token))
    response.raise_for_status()
    return (response.json() or {}).get("login"), parse_token_expiration(
        response.headers.get("github-authentication-token-expiration"))


def list_visible_repositories(api_base_url: str, token: str,
                              client: Optional[httpx.Client] = None) -> List[Dict[str, Any]]:
    """Token'in erisebildigi repolar (fine-grained token'da GitHub'da secilen repolar, classic token'da kullanicinin
    eristigi her sey). Sayfalar 100'luk; MAX_PAGES'ten sonrasi alinmaz."""
    repos: List[Dict[str, Any]] = []
    seen: set = set()
    with _http(client) as http:
        for page in range(1, MAX_PAGES + 1):
            response = http.get(
                f"{api_base_url.rstrip('/')}/user/repos",
                params={"per_page": 100, "page": page, "sort": "full_name"}, headers=_headers(token),
            )
            response.raise_for_status()
            batch = response.json() or []
            for repo in batch:
                if repo.get("id") not in seen:
                    seen.add(repo.get("id"))
                    repos.append(repo)
            if len(batch) < 100:
                break
        else:
            LOG.warning("Baglanti repo listesi %d sayfada kesildi (en fazla %d repo)", MAX_PAGES, MAX_PAGES * 100)
    return repos


def fetch_repository(api_base_url: str, token: str, full_name: str,
                     client: Optional[httpx.Client] = None) -> Dict[str, Any]:
    with _http(client) as http:
        response = http.get(f"{api_base_url.rstrip('/')}/repos/{full_name}", headers=_headers(token))
    response.raise_for_status()
    return response.json()


@dataclass
class SyncResult:
    visible: int = 0
    added: List[int] = field(default_factory=list)
    deactivated: List[int] = field(default_factory=list)
    error: Optional[str] = None


def _fill(row: GithubConnectionRepo, repo: Dict[str, Any], now: dt.datetime) -> None:
    row.github_repo_id = int(repo["id"])
    row.full_name = repo["full_name"]
    row.default_branch = repo.get("default_branch") or "main"
    row.visibility = repo.get("visibility") or ("private" if repo.get("private") else "public")
    row.archived = bool(repo.get("archived"))
    row.fork = bool(repo.get("fork"))
    row.state = STATE_VISIBLE
    row.error = None
    row.last_seen_at = now


def _rows(session: Session, conn_id: int) -> List[GithubConnectionRepo]:
    return list(session.execute(
        select(GithubConnectionRepo).where(GithubConnectionRepo.connection_id == conn_id)
        .order_by(GithubConnectionRepo.id)
    ).scalars().all())


def _refresh_discovered(session: Session, conn: GithubConnection, repos: Iterable[Dict[str, Any]],
                        now: dt.datetime, initial: bool) -> int:
    """Token'in gordugu listeyi tabloya yansitir. Yeni gorulen repo: ilk senkronda (onizleme) varsayilan kurala
    gore isaretli gelir; sonrasinda yalniz `auto_add_new` ise secilir. Listeden dusen repo 'gone' olur."""
    existing = _rows(session, conn.id)
    by_id = {r.github_repo_id: r for r in existing if r.github_repo_id is not None}
    by_name = {r.full_name.lower(): r for r in existing}
    seen_ids = set()
    for repo in repos:
        repo_id = int(repo["id"])
        seen_ids.add(repo_id)
        row = by_id.get(repo_id) or by_name.get(str(repo["full_name"]).lower())
        if row is None:
            wanted = default_selected(bool(repo.get("archived")), bool(repo.get("fork")), conn.skip_archived, conn.skip_forks)
            row = GithubConnectionRepo(connection_id=conn.id, full_name=repo["full_name"],
                                       selected=wanted and (initial or conn.auto_add_new), first_seen_at=now)
            session.add(row)
            by_name[str(repo["full_name"]).lower()] = row
        _fill(row, repo, now)
        by_id[repo_id] = row
    for row in existing:
        if row.state == STATE_VISIBLE and row.github_repo_id not in seen_ids:
            row.state = STATE_GONE
    session.flush()
    return len(seen_ids)


def _refresh_listed(session: Session, conn: GithubConnection, api_base_url: str, token: str,
                    client: httpx.Client, now: dt.datetime) -> int:
    """'list' modu: listedeki her repo tek tek sorulur. Erisilemeyen 'not_found' olur (hatasiyla), diger repolar
    etkilenmez. 401 tum baglantiyi hataya dusurur (token gecersiz) -- cagiran taraf yakalar."""
    visible = 0
    seen_ids: Dict[int, GithubConnectionRepo] = {}
    for row in _rows(session, conn.id):
        try:
            data = fetch_repository(api_base_url, token, row.full_name, client)
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code in (403, 404):
                row.state, row.error = STATE_NOT_FOUND, github_error_message(exc)
                continue
            raise
        repo_id = int(data["id"])
        if repo_id in seen_ids:  # ayni repo listede iki farkli adla (ör. yeniden adlandirilmis) -> tek satir kalir
            session.delete(row)
            continue
        _fill(row, data, now)
        seen_ids[repo_id] = row
        visible += 1
    session.flush()
    return visible


def _materialize(session: Session, conn: GithubConnection, now: dt.datetime, result: SyncResult) -> None:
    """Secili + gorunen repolari `repositories`e yazar, digerlerini (bu baglantinin olanlari) pasif yapar."""
    wanted: Dict[int, GithubConnectionRepo] = {
        row.github_repo_id: row for row in _rows(session, conn.id)
        if row.selected and row.state == STATE_VISIBLE and row.github_repo_id is not None
    }
    for repo_id, row in wanted.items():
        owner, name = row.full_name.split("/", 1)
        fields = {
            "full_name": row.full_name, "owner": owner, "name": name,
            "default_branch": row.default_branch or "main", "visibility": row.visibility or "private",
            "archived": row.archived, "fork": row.fork,
        }
        repo = session.get(Repository, repo_id)
        if repo is None:
            clash = session.execute(
                select(Repository.github_repo_id).where(Repository.full_name == row.full_name)
            ).scalar_one_or_none()
            if clash is not None:
                row.error = "Panelde aynı adlı eski bir repo kaydı var; o kayıt kaldırılmadan eklenemez."
                continue
            session.add(Repository(github_repo_id=repo_id, discovered_via="connection", connection_id=conn.id,
                                   is_active=True, **fields))
            result.added.append(repo_id)
            continue
        if repo.discovered_via == "github_app":
            continue  # GitHub App zaten tariyor
        if repo.connection_id not in (None, conn.id):
            continue  # baska bir baglantinin reposu
        newly = (not repo.is_active) or repo.connection_id != conn.id
        for attr, value in fields.items():
            setattr(repo, attr, value)
        repo.discovered_via = "connection"
        repo.connection_id = conn.id
        repo.is_active = True
        legacy = session.get(RepoCredential, repo_id)
        if legacy is not None:
            session.delete(legacy)  # eski tekil token: artik token baglantidan gelir
        if newly:
            result.added.append(repo_id)
    for repo in session.execute(
        select(Repository).where(Repository.connection_id == conn.id, Repository.discovered_via == "connection",
                                 Repository.is_active.is_(True))
    ).scalars().all():
        if repo.github_repo_id not in wanted:
            repo.is_active = False
            result.deactivated.append(repo.github_repo_id)
    session.flush()
    stamp = int(now.timestamp())
    for repo_id in result.added:
        enqueue_job(session, "repo_check", build_idempotency_key("repo_check", repo_id, f"connection:{conn.id}:{stamp}"),
                    repo_id=repo_id, priority=100)


def _has_repos(session: Session, conn_id: int) -> bool:
    return session.execute(
        select(Repository.github_repo_id).where(Repository.connection_id == conn_id).limit(1)
    ).first() is not None


def sync_connection(session: Session, conn: GithubConnection, api_base_url: str, key: Optional[bytes],
                    http_client: Optional[httpx.Client] = None, now: Optional[dt.datetime] = None) -> SyncResult:
    """Tek bir baglantiyi senkronlar (bkz. modul aciklamasi). Hata baglantiya yazilir, istisna FIRLATILMAZ."""
    now = now or dt.datetime.now(dt.timezone.utc)
    result = SyncResult()
    conn.sync_requested_at = None

    def fail(message: str) -> SyncResult:
        conn.status, conn.last_error, conn.last_synced_at = STATUS_ERROR, message, now
        result.error = message
        return result

    if key is None:
        return fail("Sunucuda REPO_TOKEN_ENCRYPTION_KEY_PATH yapılandırılmamış.")
    try:
        token = connection_token(conn, key)
    except InvalidToken:
        return fail("Kayıtlı token çözülemedi (şifreleme anahtarı değişmiş olabilir); token'ı yeniden girin.")
    client = http_client or httpx.Client(timeout=30.0)
    initial = conn.status == STATUS_PENDING or (conn.status == STATUS_ERROR and not _has_repos(session, conn.id))
    try:
        conn.token_login, conn.token_expires_at = fetch_token_info(api_base_url, token, client)
        if conn.mode == MODE_LIST:
            result.visible = _refresh_listed(session, conn, api_base_url, token, client, now)
        else:
            repos = list_visible_repositories(api_base_url, token, client)
            owners = parse_owner_filter(conn.owner_filter)
            if owners:
                repos = [r for r in repos if str((r.get("owner") or {}).get("login", "")).lower() in owners]
            result.visible = _refresh_discovered(session, conn, repos, now, initial)
    except httpx.HTTPError as exc:
        LOG.warning("Baglanti senkronu basarisiz (#%s %s): %s", conn.id, conn.name, type(exc).__name__)
        return fail(github_error_message(exc))
    finally:
        if http_client is None:
            client.close()
    conn.last_error = None
    conn.last_synced_at = now
    if conn.status in (STATUS_PENDING, STATUS_ERROR):
        conn.status = STATUS_PREVIEW if (initial and conn.mode == MODE_DISCOVER) else STATUS_ACTIVE
    if conn.status == STATUS_ACTIVE:
        _materialize(session, conn, now, result)
    LOG.info("Baglanti senkronlandi (#%s %s): %d gorunen, %d eklenen, %d pasife alinan",
             conn.id, conn.name, result.visible, len(result.added), len(result.deactivated))
    return result


def connections_due(session: Session, interval_hours: float, now: dt.datetime) -> List[GithubConnection]:
    """Senkron sirasi gelenler: yeni (pending), elle istenen, ya da son senkronu `interval_hours`'tan eski olan
    aktif/hatali baglantilar. Onizlemedeki baglanti admin secene kadar kendiliginden yenilenmez."""
    stale_before = now - dt.timedelta(hours=interval_hours)
    out = []
    for conn in session.execute(select(GithubConnection).order_by(GithubConnection.id)).scalars().all():
        requested = conn.sync_requested_at is not None and (
            conn.last_synced_at is None or conn.sync_requested_at > conn.last_synced_at)
        stale = conn.status in (STATUS_ACTIVE, STATUS_ERROR) and (
            conn.last_synced_at is None or conn.last_synced_at < stale_before)
        if conn.status == STATUS_PENDING or requested or stale:
            out.append(conn)
    return out


def connection_poll_batches(session: Session, key: bytes) -> List[Tuple[int, StaticTokenAuth, List[Repository]]]:
    """Degisim kontrolu icin: her aktif baglanti icin (id, auth, taranacak repolar). Token cozulemeyen baglanti
    atlanir (senkron zaten hataya dusurur)."""
    batches = []
    for conn in session.execute(
        select(GithubConnection).where(GithubConnection.status == STATUS_ACTIVE).order_by(GithubConnection.id)
    ).scalars().all():
        repos = session.execute(
            select(Repository).where(
                Repository.connection_id == conn.id, Repository.discovered_via == "connection",
                Repository.is_active.is_(True), Repository.scan_excluded.is_(False),
            ).order_by(Repository.github_repo_id)
        ).scalars().all()
        if not repos:
            continue
        try:
            batches.append((conn.id, connection_auth(conn, key), list(repos)))
        except InvalidToken:
            LOG.warning("Baglanti #%s token'i cozulemedi, degisim kontrolu atlandi", conn.id)
    return batches


def chunks(items: List[Any], size: int = POLL_CHUNK_SIZE) -> Iterable[List[Any]]:
    for start in range(0, len(items), size):
        yield items[start:start + size]


__all__ = [
    "MODE_DISCOVER", "MODE_LIST", "POLL_CHUNK_SIZE", "STATUS_ACTIVE", "STATUS_PREVIEW", "SyncResult", "chunks",
    "connection_auth", "connection_poll_batches", "connection_token", "connections_due", "fetch_repository",
    "fetch_token_info", "github_error_message", "list_visible_repositories", "sync_connection",
]
