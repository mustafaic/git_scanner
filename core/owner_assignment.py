"""Otomatik sahip atama (2026-12-11 kullanici istegi): repoda EN COK COMMIT ATAN kisi o reponun sahibi olur.

Akis:
  1. Orchestrator her repo icin GitHub `contributors` verisini ceker (`orchestrator/owner_sync.py`) ->
     `repo_contributors` (yalniz GitHub kullanici adi + commit sayisi; e-posta/ad yok; bot'lar elenir).
  2. Yonetici her panel kullanicisina GitHub kullanici adini girer (`users.github_login`); eslesmeyen yazarlar
     "Sahip atama" sayfasinda listelenir, oradan tek tikla eslenir.
  3. Bu modul (SAF veritabani mantigi, ag yok) her repo icin sahip adayini hesaplar ve moda gore uygular:
       off     : hicbir sey yapilmaz
       suggest : oneriler panelde listelenir; yonetici repo basina ya da toplu onaylar
       auto    : adaylar kendiliginden `resource_owners`a 'auto' kaynakli yazilir

Kurallar (her duruma uygun olmasi icin):
  * ELLE KARAR HER ZAMAN KAZANIR: repoda elle atanmis sahip varsa (source='manual') otomatik atama o repoya dokunmaz,
    varsa otomatik sahibini de kaldirir. Yonetici otomatik sahibi elle kaldirirsa repo KILITLENIR (owner_locked).
  * En cok commit atan eslesmemisse (isten ayrilmis / harici / bot hesabi) `fallback` aciksa siradaki ESLESEN kisiye
    bakilir; kapaliysa repo "eslesme yok" kalir.
  * `min_commits` altindaki kisi sahip olmaz (tek commit'lik katki sahiplik degildir).
  * Esitlikte en cok commit'e sahip herkes (en fazla 3) sahip olur.
  * Sallanma korumasi: mevcut otomatik sahip, lider commit sayisinin %80'inin altina inmedikce degismez.
  * Pasif hesaplar aday olmaz; pasif / silinmis repolar atlanir.
  * Otomatik atama yalniz source='auto' satirlari yonetir; baska hicbir kaynaga (imaj, sunucu) dokunmaz."""

from __future__ import annotations

import datetime as dt
import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Tuple

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from core.access import KIND_REPO
from core.models import RepoContributor, Repository, ResourceOwner, User
from core.settings_store import get_setting, set_setting

OWNER_ASSIGNMENT_KEY = "owner_assignment"
OWNER_SYNC_REQUEST_KEY = "owner_sync_request"
MODE_OFF, MODE_SUGGEST, MODE_AUTO = "off", "suggest", "auto"
MODES = (MODE_OFF, MODE_SUGGEST, MODE_AUTO)
DEFAULT_SETTINGS: Dict[str, Any] = {"mode": MODE_OFF, "min_commits": 5, "fallback": True}
MIN_COMMITS_LIMITS = (1, 1000)
MAX_TIED_OWNERS = 3
KEEP_RATIO = 0.8  # mevcut otomatik sahip, lider sayisinin bu orani altina inmedikce degismez
SOURCE_MANUAL, SOURCE_AUTO = "manual", "auto"

STATUS_OFF = "off"            # kural kapali (yalniz bilgi: kimler en cok commit atiyor)
STATUS_OK = "ok"              # otomatik sahip(ler) adayla uyumlu
STATUS_SUGGEST = "suggest"    # degisiklik gerekli (oneri / uygulanacak)
STATUS_MANUAL = "manual"      # elle atanmis sahip var
STATUS_LOCKED = "locked"      # yonetici otomatik atamayi kapatti
STATUS_NO_DATA = "no_data"    # commit verisi henuz cekilmedi
STATUS_NO_MATCH = "no_match"  # commit verisi var ama eslesen / yeterli commit'li kisi yok

_LOGIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,98})$")


def clean_login(raw: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
    """(kullanici adi | None, hata | None). Bos = eslesme yok. `@ad` ve profil adresi (`github.com/ad`) kabul edilir."""
    text = (raw or "").strip()
    if not text:
        return None, None
    text = re.sub(r"^(?:https?://)?(?:www\.)?github\.com/", "", text, flags=re.I).strip("/@ ")
    if not _LOGIN_RE.match(text) or text.endswith("-") or "--" in text:
        return None, "GitHub kullanıcı adı geçersiz (harf, rakam ve tire; ör. ali-yilmaz)."
    return text, None


def assignment_settings(session: Session) -> Dict[str, Any]:
    stored = get_setting(session, OWNER_ASSIGNMENT_KEY) or {}
    out = {**DEFAULT_SETTINGS, **stored}
    if out["mode"] not in MODES:
        out["mode"] = MODE_OFF
    try:
        out["min_commits"] = min(max(int(out["min_commits"]), MIN_COMMITS_LIMITS[0]), MIN_COMMITS_LIMITS[1])
    except (TypeError, ValueError):
        out["min_commits"] = DEFAULT_SETTINGS["min_commits"]
    out["fallback"] = out["fallback"] is not False
    return out


def save_settings(session: Session, mode: str, min_commits: int, fallback: bool, user_id: Optional[int] = None) -> Dict[str, Any]:
    value = {"mode": mode if mode in MODES else MODE_OFF,
             "min_commits": min(max(int(min_commits), MIN_COMMITS_LIMITS[0]), MIN_COMMITS_LIMITS[1]),
             "fallback": bool(fallback)}
    set_setting(session, OWNER_ASSIGNMENT_KEY, value, updated_by_user_id=user_id)
    return value


@dataclass
class Candidate:
    login: str
    contributions: int
    user: User


@dataclass
class RepoPlan:
    repo: Repository
    contributors: List[Tuple[str, int]]
    status: str
    candidates: List[Candidate] = field(default_factory=list)  # onerilen / olmasi gereken otomatik sahipler
    auto_owners: List[User] = field(default_factory=list)       # simdiki otomatik sahipler
    manual_owners: List[User] = field(default_factory=list)     # simdiki elle atanmis sahipler
    top_login: Optional[str] = None                             # en cok commit atan (eslesmis olsun olmasin)
    top_unmapped: Optional[str] = None                          # eslesmemis lider (haritalama ipucu)


def pick_candidates(contributors: List[Tuple[str, int]], users_by_login: Dict[str, User], *, min_commits: int,
                    fallback: bool, current_auto_ids: Iterable[int] = ()) -> List[Candidate]:
    """Saf secim kurali (testlenebilir). `contributors`: commit sayisina gore azalan (login, sayi)."""
    mapped: List[Candidate] = []
    for index, (login, count) in enumerate(contributors):
        user = users_by_login.get(login.lower())
        if user is None or not user.is_active:
            if index == 0 and not fallback:
                return []  # lider eslesmemis ve "siradakine dus" kapali
            continue
        if count < min_commits:
            break  # liste azalan: gerisi de yetersiz
        mapped.append(Candidate(login, count, user))
    if not mapped:
        return []
    top = mapped[0].contributions
    near = [c for c in mapped if c.contributions >= top * KEEP_RATIO]
    keep = [c for c in near if c.user.id in set(current_auto_ids)]
    if keep:
        return keep
    return [c for c in mapped if c.contributions == top][:MAX_TIED_OWNERS]


def _users_by_login(session: Session) -> Dict[str, User]:
    return {u.github_login.lower(): u for u in session.execute(
        select(User).where(User.github_login.is_not(None))).scalars()}


def plan_repos(session: Session, settings: Optional[Dict[str, Any]] = None) -> List[RepoPlan]:
    """Her aktif repo icin durum + aday. Veritabanini DEGISTIRMEZ."""
    settings = settings or assignment_settings(session)
    users = _users_by_login(session)
    by_id = {u.id: u for u in session.execute(select(User)).scalars()}
    repos = session.execute(select(Repository).where(Repository.is_active.is_(True)).order_by(Repository.full_name)).scalars().all()
    contributors: Dict[int, List[Tuple[str, int]]] = {}
    for repo_id, login, count in session.execute(
        select(RepoContributor.repo_id, RepoContributor.login, RepoContributor.contributions)
        .order_by(RepoContributor.contributions.desc(), RepoContributor.login)
    ).all():
        contributors.setdefault(repo_id, []).append((login, count))
    owners: Dict[str, Dict[str, List[User]]] = {}
    for key, user_id, source in session.execute(
        select(ResourceOwner.resource_key, ResourceOwner.user_id, ResourceOwner.source)
        .where(ResourceOwner.resource_type == KIND_REPO)
    ).all():
        if user_id in by_id:
            owners.setdefault(key, {SOURCE_MANUAL: [], SOURCE_AUTO: []})[
                SOURCE_AUTO if source == SOURCE_AUTO else SOURCE_MANUAL].append(by_id[user_id])

    plans: List[RepoPlan] = []
    for repo in repos:
        rows = contributors.get(repo.github_repo_id, [])
        held = owners.get(str(repo.github_repo_id), {SOURCE_MANUAL: [], SOURCE_AUTO: []})
        plan = RepoPlan(repo=repo, contributors=rows, status=STATUS_NO_DATA, auto_owners=held[SOURCE_AUTO],
                        manual_owners=held[SOURCE_MANUAL], top_login=rows[0][0] if rows else None)
        if rows and plan.top_login.lower() not in users:
            plan.top_unmapped = plan.top_login
        if repo.owner_locked:
            plan.status = STATUS_LOCKED
        elif held[SOURCE_MANUAL]:
            plan.status = STATUS_MANUAL
        elif not rows:
            plan.status = STATUS_NO_DATA
        else:
            plan.candidates = pick_candidates(rows, users, min_commits=settings["min_commits"],
                                              fallback=settings["fallback"],
                                              current_auto_ids=[u.id for u in held[SOURCE_AUTO]])
            if not plan.candidates:
                plan.status = STATUS_NO_MATCH
            elif {c.user.id for c in plan.candidates} == {u.id for u in held[SOURCE_AUTO]}:
                plan.status = STATUS_OK
            else:
                plan.status = STATUS_SUGGEST
        if settings["mode"] == MODE_OFF and plan.status in (STATUS_SUGGEST,):
            plan.status = STATUS_OFF
        plans.append(plan)
    return plans


def apply_plan(session: Session, plans: Iterable[RepoPlan], *, actor_id: Optional[int] = None) -> List[Dict[str, Any]]:
    """Onerileri uygular (`STATUS_SUGGEST`) ve elle sahibi olan repolardaki otomatik sahipleri temizler. Kural
    kapaliyken (`STATUS_OFF`) hicbir sey uygulanmaz.
    Donen: degisen repo basina {'repo', 'repo_id', 'added', 'removed'} (denetim kaydi icin)."""
    changes: List[Dict[str, Any]] = []
    for plan in plans:
        key = str(plan.repo.github_repo_id)
        added: List[str] = []
        removed: List[str] = []
        if plan.status == STATUS_MANUAL and plan.auto_owners:
            wanted: set = set()
        elif plan.status == STATUS_SUGGEST:
            wanted = {c.user.id for c in plan.candidates}
        else:
            continue
        current = {u.id: u for u in plan.auto_owners}
        for user_id, user in current.items():
            if user_id not in wanted:
                session.execute(delete(ResourceOwner).where(
                    ResourceOwner.user_id == user_id, ResourceOwner.resource_type == KIND_REPO,
                    ResourceOwner.resource_key == key, ResourceOwner.source == SOURCE_AUTO))
                removed.append(user.username)
        for candidate in plan.candidates if plan.status != STATUS_MANUAL else []:
            if candidate.user.id in wanted and candidate.user.id not in current:
                session.add(ResourceOwner(user_id=candidate.user.id, resource_type=KIND_REPO, resource_key=key,
                                          source=SOURCE_AUTO, created_by_user_id=actor_id))
                added.append(candidate.user.username)
        if added or removed:
            changes.append({"repo": plan.repo.full_name, "repo_id": plan.repo.github_repo_id, "added": added, "removed": removed})
    session.flush()
    return changes


def run_auto_assignment(session: Session, actor_id: Optional[int] = None) -> List[Dict[str, Any]]:
    """Mod 'auto' ise tum onerileri uygular; degilse bir sey yapmaz. Orchestrator ve panel (eslestirme / ayar
    degisince) cagirir."""
    settings = assignment_settings(session)
    if settings["mode"] != MODE_AUTO:
        return []
    return apply_plan(session, plan_repos(session, settings), actor_id=actor_id)


def unmapped_authors(session: Session, plans: Optional[List[RepoPlan]] = None, limit: int = 40) -> List[Dict[str, Any]]:
    """Panel kullanicisina eslenmemis yazarlar: once en cok repoda lider olanlar. Eslestirme tek tikla yapilir."""
    users = _users_by_login(session)
    stats: Dict[str, Dict[str, Any]] = {}
    for plan in plans if plans is not None else plan_repos(session):
        for index, (login, count) in enumerate(plan.contributors):
            if login.lower() in users:
                continue
            row = stats.setdefault(login, {"login": login, "commits": 0, "repos": 0, "leads": 0})
            row["commits"] += count
            row["repos"] += 1
            row["leads"] += 1 if index == 0 else 0
    return sorted(stats.values(), key=lambda r: (-r["leads"], -r["commits"], r["login"].lower()))[:limit]


def set_github_login(session: Session, user: User, raw: Optional[str]) -> Optional[str]:
    """Kullaniciya GitHub kullanici adi yazar. Donen: hata metni | None. Ayni ad baska kullanicida varsa reddedilir."""
    login, error = clean_login(raw)
    if error:
        return error
    if login is not None:
        taken = session.execute(
            select(User).where(func.lower(User.github_login) == login.lower(), User.id != user.id)).scalar_one_or_none()
        if taken is not None:
            return f"Bu GitHub kullanıcı adı zaten {taken.username} kullanıcısına bağlı."
    user.github_login = login
    return None


def release_auto_owner(session: Session, user_id: int, repo_key: str) -> bool:
    """Yonetici otomatik sahibi elle kaldirdi: repo kilitlenir (otomatik atama bir daha eklemez)."""
    repo = session.get(Repository, int(repo_key)) if repo_key.isdigit() else None
    if repo is None or repo.owner_locked:
        return False
    repo.owner_locked = True
    return True


# ---- elle "commit verisini yenile" istegi (panel kaydeder, orchestrator calistirir) -----------------------------

REQUEST_STALE_AFTER = dt.timedelta(hours=1)


def sync_state(session: Session) -> Dict[str, Any]:
    raw = dict(get_setting(session, OWNER_SYNC_REQUEST_KEY) or {})
    for key in ("requested_at", "finished_at"):
        try:
            raw[key] = dt.datetime.fromisoformat(raw[key]) if raw.get(key) else None
        except (TypeError, ValueError):
            raw[key] = None
    return raw


def sync_in_progress(state: Dict[str, Any], now: Optional[dt.datetime] = None) -> bool:
    at = state.get("requested_at")
    return (state.get("status") in ("pending", "running") and at is not None
            and (now or dt.datetime.now(dt.timezone.utc)) - at < REQUEST_STALE_AFTER)


def request_sync(session: Session, username: str, user_id: Optional[int] = None) -> bool:
    """Commit verisini simdi yenileme istegi; zaten bekleyen / suren istek varsa False."""
    if sync_in_progress(sync_state(session)):
        return False
    set_setting(session, OWNER_SYNC_REQUEST_KEY, {
        "status": "pending", "requested_at": dt.datetime.now(dt.timezone.utc).isoformat(), "requested_by": username,
    }, updated_by_user_id=user_id)
    return True


def save_sync_state(session: Session, state: Dict[str, Any]) -> None:
    set_setting(session, OWNER_SYNC_REQUEST_KEY,
                {k: (v.isoformat() if isinstance(v, dt.datetime) else v) for k, v in state.items()})
