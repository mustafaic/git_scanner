"""Repository suggestions and auto-assignment use the highest eligible commit count.
Manual owners and locked repositories always take precedence.
"""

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
MODE_SUGGEST, MODE_AUTO = "suggest", "auto"
MODES = (MODE_SUGGEST, MODE_AUTO)
MAX_TIED_OWNERS = 3
SOURCE_MANUAL, SOURCE_AUTO = "manual", "auto"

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
    # Old installations may still store "off" and a commit threshold.
    return {"mode": MODE_AUTO if stored.get("mode") == MODE_AUTO else MODE_SUGGEST,
            "fallback": stored.get("fallback") is not False}


def save_settings(session: Session, mode: str, fallback: bool, user_id: Optional[int] = None) -> Dict[str, Any]:
    value = {"mode": mode if mode in MODES else MODE_SUGGEST, "fallback": bool(fallback)}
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


def pick_candidates(contributors: List[Tuple[str, int]], users_by_login: Dict[str, User], *,
                    fallback: bool) -> List[Candidate]:
    """Contributors are sorted by count descending, then login. Include eligible ties."""
    leaders: List[Candidate] = []
    for login, count in contributors:
        if leaders and count < leaders[0].contributions:
            break
        if not fallback and count < contributors[0][1]:
            break
        user = users_by_login.get(login.lower())
        if user and user.is_active and count > 0:
            leaders.append(Candidate(login, count, user))
            if len(leaders) == MAX_TIED_OWNERS:
                break
    return leaders


def _users_by_login(session: Session) -> Dict[str, User]:
    return {u.github_login.lower(): u for u in session.execute(
        select(User).where(User.github_login.is_not(None))).scalars()}


def plan_repos(session: Session, settings: Optional[Dict[str, Any]] = None, *, include_inactive: bool = False) -> List[RepoPlan]:
    """Her aktif repo icin durum + aday. Veritabanini DEGISTIRMEZ."""
    settings = settings or assignment_settings(session)
    users = _users_by_login(session)
    by_id = {u.id: u for u in session.execute(select(User)).scalars()}
    query = select(Repository).order_by(Repository.full_name)
    repos = session.scalars(query if include_inactive else query.where(Repository.is_active.is_(True))).all()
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
        if not repo.is_active:
            plan.status = "inactive"
        elif repo.owner_locked:
            plan.status = STATUS_LOCKED
        elif held[SOURCE_MANUAL]:
            plan.status = STATUS_MANUAL
        elif not rows:
            plan.status = STATUS_NO_DATA
        else:
            plan.candidates = pick_candidates(rows, users, fallback=settings["fallback"])
            if not plan.candidates:
                plan.status = STATUS_NO_MATCH
            elif {c.user.id for c in plan.candidates} == {u.id for u in held[SOURCE_AUTO]}:
                plan.status = STATUS_OK
            else:
                plan.status = STATUS_SUGGEST
        plans.append(plan)
    return plans


def apply_plan(session: Session, plans: Iterable[RepoPlan], *, actor_id: Optional[int] = None) -> List[Dict[str, Any]]:
    """Onerileri uygular (`STATUS_SUGGEST`) ve elle sahibi olan repolardaki otomatik sahipleri temizler.
    Donen: degisen repo basina {'repo', 'repo_id', 'added', 'removed'} (denetim kaydi icin)."""
    changes: List[Dict[str, Any]] = []
    for plan in sorted(plans, key=lambda item: item.repo.github_repo_id):
        if plan.status not in (STATUS_MANUAL, STATUS_SUGGEST):
            continue
        repo = session.get(Repository, plan.repo.github_repo_id, with_for_update=True, populate_existing=True)
        if repo is None or not repo.is_active or repo.owner_locked:
            continue
        key = str(repo.github_repo_id)
        owners = session.execute(select(ResourceOwner.source, User).join(User, User.id == ResourceOwner.user_id)
                                 .where(ResourceOwner.resource_type == KIND_REPO, ResourceOwner.resource_key == key)).all()
        current = {user.id: user for source, user in owners if source == SOURCE_AUTO}
        manual = any(source != SOURCE_AUTO for source, _ in owners)
        candidates = plan.candidates if plan.status == STATUS_SUGGEST and not manual else []
        wanted = {candidate.user.id for candidate in candidates}
        added: List[str] = []
        removed: List[str] = []
        for user_id, user in current.items():
            if user_id not in wanted:
                session.execute(delete(ResourceOwner).where(
                    ResourceOwner.user_id == user_id, ResourceOwner.resource_type == KIND_REPO,
                    ResourceOwner.resource_key == key, ResourceOwner.source == SOURCE_AUTO))
                removed.append(user.username)
        for candidate in candidates:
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


def unmapped_authors(session: Session) -> List[Dict[str, Any]]:
    """Aggregate all unmatched contributors without loading repository plans or password hashes."""
    ranks = select(
        RepoContributor.login, RepoContributor.contributions,
        func.rank().over(partition_by=RepoContributor.repo_id,
                         order_by=RepoContributor.contributions.desc()).label("position"),
    ).join(Repository, Repository.github_repo_id == RepoContributor.repo_id).where(Repository.is_active.is_(True)).subquery()
    login = func.lower(ranks.c.login)
    leads = func.count().filter(ranks.c.position == 1)
    commits = func.sum(ranks.c.contributions)
    query = (select(func.min(ranks.c.login).label("login"), commits.label("commits"),
                    func.count().label("repos"), leads.label("leads"))
             .outerjoin(User, func.lower(User.github_login) == login)
             .where(User.id.is_(None)).group_by(login).order_by(leads.desc(), commits.desc(), login))
    return [dict(row) for row in session.execute(query).mappings()]


def set_github_login(session: Session, user: User, raw: Optional[str]) -> Optional[str]:
    """Kullaniciya GitHub kullanici adi yazar. Donen: hata metni | None. Ayni ad baska kullanicida varsa reddedilir."""
    login, error = clean_login(raw)
    if error:
        return error
    if login is not None:
        query = select(User).where(func.lower(User.github_login) == login.lower())
        if user.id is not None:
            query = query.where(User.id != user.id)
        taken = session.execute(query).scalar_one_or_none()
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
