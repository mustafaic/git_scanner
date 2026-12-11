"""GitHub baglantilari (2026-12-11): `app` ve `orchestrator`in ORTAK kullandigi saf yardimcilar (DB/IO yok).

Bir baglanti = TEK token + kapsam. Repo listesi ya token'in gordugu repolardan secilir ('discover') ya da admin'in
yazdigi listedir ('list'). GitHub'a yalniz orchestrator baglanir (orchestrator/connections.py)."""

from __future__ import annotations

import datetime as dt
import re
from typing import Any, Iterable, List, Optional, Set, Tuple
from urllib.parse import urlsplit

MODE_DISCOVER = "discover"
MODE_LIST = "list"
MODES = (MODE_DISCOVER, MODE_LIST)

STATUS_PENDING = "pending"
STATUS_PREVIEW = "preview"
STATUS_ACTIVE = "active"
STATUS_ERROR = "error"

STATE_PENDING = "pending"
STATE_VISIBLE = "visible"
STATE_GONE = "gone"
STATE_NOT_FOUND = "not_found"

# Token suresinin dolmasina bu kadar gun kala panelde uyari gosterilir.
EXPIRY_WARNING_DAYS = 14
# Listeyle ekleme ust siniri (yanlislikla yapistirilan dev metin kuyrugu sismesin).
MAX_LISTED_REPOS = 500
NAME_MAX = 200

_SEGMENT = re.compile(r"^[A-Za-z0-9_.-]+$")


def parse_repo_ref(raw: str) -> Optional[str]:
    """'owner/repo' ya da tam GitHub URL'si (github.com, GHE.com, GHES) -> 'owner/repo'. Gecersizse None."""
    raw = (raw or "").strip().rstrip("/")
    if not raw:
        return None
    if raw.startswith("http://") or raw.startswith("https://"):
        path = urlsplit(raw).path.strip("/")
    else:
        path = raw
    parts = [p for p in path.split("/") if p]
    if len(parts) != 2:
        return None
    owner, name = parts
    if name.endswith(".git"):
        name = name[: -len(".git")]
    if not owner or not name or not _SEGMENT.match(owner) or not _SEGMENT.match(name):
        return None
    return f"{owner}/{name}"


def parse_repo_list(text: str) -> Tuple[List[str], List[str]]:
    """Satir/virgul/bosluk ile ayrilmis repo listesi -> (gecerli 'owner/repo' listesi, gecersiz girdiler).
    Buyuk/kucuk harf farki tekrar sayilir (GitHub adlari harf duyarsizdir); ilk yazilis korunur."""
    valid: List[str] = []
    invalid: List[str] = []
    seen: Set[str] = set()
    for token in re.split(r"[\s,;]+", text or ""):
        if not token:
            continue
        ref = parse_repo_ref(token)
        if ref is None:
            invalid.append(token[:200])
            continue
        if ref.lower() in seen:
            continue
        seen.add(ref.lower())
        valid.append(ref)
    return valid, invalid


def parse_owner_filter(text: Optional[str]) -> Set[str]:
    """'org1, org2' -> {'org1', 'org2'} (kucuk harf). Bos = filtre yok."""
    return {part.strip().lower() for part in re.split(r"[\s,;]+", text or "") if part.strip()}


def owner_of(full_name: str) -> str:
    return full_name.split("/", 1)[0]


def default_selected(archived: bool, fork: bool, skip_archived: bool, skip_forks: bool) -> bool:
    """Yeni gorulen bir repo varsayilan olarak secili mi (onizlemede isaretli gelir / otomatik eklenir)."""
    return not (archived and skip_archived) and not (fork and skip_forks)


def parse_token_expiration(value: Optional[str]) -> Optional[dt.datetime]:
    """GitHub `github-authentication-token-expiration` basligi: '2027-02-01 12:00:00 UTC' ya da
    '2027-02-01 12:00:00 +0300'. Okunamazsa None (sure bilgisi yalniz uyari icindir)."""
    if not value:
        return None
    value = value.strip()
    try:
        if value.endswith(" UTC"):
            return dt.datetime.strptime(value[:-4], "%Y-%m-%d %H:%M:%S").replace(tzinfo=dt.timezone.utc)
        return dt.datetime.strptime(value, "%Y-%m-%d %H:%M:%S %z").astimezone(dt.timezone.utc)
    except ValueError:
        return None


def expires_soon(expires_at: Optional[dt.datetime], now: dt.datetime, days: int = EXPIRY_WARNING_DAYS) -> bool:
    return expires_at is not None and expires_at - now <= dt.timedelta(days=days)


def connection_busy(conn: Any) -> bool:
    """Orchestrator'in henuz islemedigi bir dogrulama / senkron istegi var mi (panel bu sirada sayfayi yeniler).
    `sync_requested_at` senkron basinda temizlenir (orchestrator/connections.py::sync_connection)."""
    return conn.status == STATUS_PENDING or conn.sync_requested_at is not None


def group_by_owner(full_names: Iterable[str]) -> List[Tuple[str, int]]:
    """Onizleme ozeti: [('acme-platform', 42), ...] (cok repolu sahip once)."""
    counts: dict = {}
    for name in full_names:
        owner = owner_of(name)
        counts[owner] = counts.get(owner, 0) + 1
    return sorted(counts.items(), key=lambda item: (-item[1], item[0].lower()))
