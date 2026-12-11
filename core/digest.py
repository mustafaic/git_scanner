"""Gunluk ozet bildirimi (e-posta + Teams).

Iki parca (2026-12-06 kullanici istegi: "tarama tarihi ve neler tarandigi onemli"):
  * `build_digest` -> metinler: 'body' (e-posta, isimli; asagidaki 2026-12-09 notu) ve 'teams' (rapor zamani,
    kapsanan donem, taranan kaynak SAYILARI, kategori basina CVSS >= 7 acik/yeni/kapanan sayilari; SADECE sayi:
    repo/paket/CVE/host adi ASLA girmez -- docs/THREAT_MODEL.md madde 9).
  * Ayrinti listesi: core/digest_report.py (bu sayilarin arkasindaki bulgular, tek .md dosyasi, yalniz e-posta
    eki). Bildirimler sayfasindaki "E-posta bicimi" ayari eki acar/kapatir.

Kural panel sayfalariyla ayni: ACIK = OPEN/IN_PROGRESS/REOPENED (baseline dahil), KAPANAN = RESOLVED ve
`resolved_at` pencere icinde, YENI = `first_seen_at` pencere icinde ve hala acik. CVSS skoru olmayan bulgu 7+
sayilmaz. Ayni zafiyetin takma adli kayitlari (GHSA / PYSEC / CVE) bir kez sayilir (`dedupe_items`). Kapsam "patchable" ise (Bildirimler -> "Yalniz yamasi yayimlanmislar") yalniz fix_status =
PATCH_AVAILABLE bulgular sayilir; "yamasi yeni cikan" = pencere icinde FIX_AVAILABLE olayi alan acik bulgu.

2026-12-08 kullanici istegi ("kritik acigin uzun sure kapanmamasi buyuk problem, bildirim dogru his vermeli"):
  * Hedef kapanma suresi (SLA, core/sla.py; panelle AYNI ayar ve kural: ilk gorulme gunu + tier gunu): her acik
    bulgunun hedef tarihi / kalan ya da gecikme gunu hesaplanir. Ozetin en ustunde "Dikkat gerektirenler" bolumu ve
    gecikme varsa konu satirinda [ACIL] / [DIKKAT] isareti.
  * Taramadan cikarilmis kaynaklarin (haric repo / imaj, devre disi ya da pasif kaynak) acik bulgulari artik
    taranmadigi icin hic KAPANAMAZ: "Hala acik" sayisina girmez, ayri satirda ("stale") gosterilir.

2026-12-09 kullanici istegi (e-posta metni yeniden duzenlendi): ust bilgi (rapor / son tarama zamani, kapsam) ->
KRITIK bolumu (gecikmis, suresi dolmak uzere ya da kritik her acik bir satir: CVE - kaynak - CVSS - gecikme) ->
Repolar / Sunucular / Docker imajlari basliklari altinda taranan HER kaynak bir satir (hala acik / yeni / kapanan)
-> uyarilar -> panel linki. Bu metin ISIM icerir: yalniz kurum ici e-postaya gider. Teams'e (dis hizmet) giden
metin ayridir ve yalniz sayi icerir (`build_digest(...)["teams"]`, docs/THREAT_MODEL.md madde 9)."""

from __future__ import annotations

import datetime as dt
import html
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from core.access import AccessScope, FULL_ACCESS
from core.models import (
    Finding, FindingEvent, Host, HostFinding, HostFindingEvent, HostScan, Image, ImageFinding, ImageFindingEvent,
    ImageInstance, Job, RepoImageRef, Repository, ScanRun, SystemHeartbeat,
)
from core.settings_store import SLA_DAYS_KEY, get_setting
from core.sla import compute_due_date, days_remaining, merged_sla_days

HIGH_CVSS_MIN = 7.0
CRITICAL_CVSS_MIN = 9.0
DUE_SOON_DAYS = 2  # hedef tarihe bu kadar gun (ve daha az) kalan acik "suresi doluyor" sayilir
OPEN_STATUSES = ("OPEN", "IN_PROGRESS", "REOPENED")
PATCH_AVAILABLE = "PATCH_AVAILABLE"
CATEGORY_LABELS = {"repos": "Repolar", "images": "Docker imajları", "servers": "Sunucular"}
EMAIL_CATEGORY_ORDER = ("repos", "servers", "images")  # e-posta metnindeki sira (kullanici istegi)
CRITICAL_LIST_MAX = 50  # e-postadaki kritik listesi; fazlasi "ekteki Excel'de / panelde" notuyla kesilir
SOURCE_LIST_MAX = 100  # kategori basina kaynak satiri; fazlasi tek satirda ozetlenir
SOURCE_KIND = {"repos": "repo", "images": "imaj", "servers": "sunucu"}
CATEGORY_TITLES = {"repos": "REPOLAR", "images": "DOCKER İMAJLARI", "servers": "SUNUCULAR"}  # str.upper() "İ" bilmez
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]+")
_MODELS = {"repos": (Finding, FindingEvent), "images": (ImageFinding, ImageFindingEvent),
           "servers": (HostFinding, HostFindingEvent)}
_OK_HOST_SCANS = ("collected", "success", "partial", "inventory")


# ---- zaman yardimcilari -------------------------------------------------------------------------------------

def _tz(tz_name: str) -> dt.tzinfo:
    try:
        return ZoneInfo(tz_name)
    except (ZoneInfoNotFoundError, ValueError):
        return dt.timezone.utc


def tz_label(tz_name: str) -> str:
    return "Türkiye saati" if tz_name == "Europe/Istanbul" else (tz_name or "UTC")


def fmt_time(value: Optional[dt.datetime], tz_name: str) -> str:
    if value is None:
        return "-"
    aware = value if value.tzinfo is not None else value.replace(tzinfo=dt.timezone.utc)
    return aware.astimezone(_tz(tz_name)).strftime("%d.%m.%Y %H:%M")


# ---- sayilar ------------------------------------------------------------------------------------------------

@dataclass
class DigestItem:
    """Ozetteki bir sayinin arkasindaki TEK zafiyet (ayni zafiyetin takma adli kayitlari birlestirilmis)."""
    source: Any  # repo_id | image_digest | host_id
    ids: List[str]  # asil kimlik once, sonra takma adlar
    package: str
    version: str
    where: str  # repo: dosya (ekosistem) | imaj: paket turu | sunucu: kurulu ikili paketler
    fix_status: Optional[str]
    fix_version: Optional[str]
    cvss: Optional[float]
    kev: bool
    first_seen: Optional[dt.datetime]
    resolved_at: Optional[dt.datetime] = None
    new: bool = False
    fix_published: bool = False
    due: Optional[dt.date] = None  # hedef kapanma tarihi (SLA)
    days_left: Optional[int] = None  # hedefe kalan gun; NEGATIF = o kadar gun gecikmis
    days_open: Optional[int] = None  # ilk gorulmeden bugune (acik) gun

    @property
    def critical(self) -> bool:
        """Kritik = aktif istismar edilen (KEV) ya da CVSS >= 9."""
        return self.kev or (self.cvss is not None and self.cvss >= CRITICAL_CVSS_MIN)

    @property
    def overdue(self) -> bool:
        return self.days_left is not None and self.days_left < 0

    @property
    def due_soon(self) -> bool:
        return self.days_left is not None and 0 <= self.days_left <= DUE_SOON_DAYS

    @property
    def overdue_days(self) -> int:
        return -self.days_left if self.overdue else 0


def _aware(value: Optional[dt.datetime]) -> Optional[dt.datetime]:
    if value is None or value.tzinfo is not None:
        return value
    return value.replace(tzinfo=dt.timezone.utc)


def _group_key(key: str, f: Any) -> tuple:
    if key == "repos":
        return (f.repo_id, f.lockfile_path, f.package_name, f.version)
    if key == "images":
        return (f.image_digest, f.pkg_type, f.package_name, f.version)
    return (f.host_id, f.source_package, f.version)


def _item(key: str, members: List[Any], since: dt.datetime, fix_ids: set,
          sla_days: Optional[Dict[str, int]] = None, today: Optional[dt.date] = None) -> DigestItem:
    members = sorted(members, key=lambda f: (not f.kev, -float(f.severity_cvss_score or 0), f.canonical_vulnerability_id))
    rep = members[0]
    ids = [rep.canonical_vulnerability_id]
    for f in members:
        for i in [f.canonical_vulnerability_id, *(f.aliases or [])]:
            if i not in ids:
                ids.append(i)
    patched = [f for f in members if f.fix_status == PATCH_AVAILABLE]
    firsts = [_aware(f.first_seen_at) for f in members if f.first_seen_at is not None]
    resolved = [_aware(f.resolved_at) for f in members if getattr(f, "resolved_at", None) is not None]
    if key == "repos":
        where = f"{rep.lockfile_path} ({rep.ecosystem})"
    elif key == "images":
        where = rep.pkg_type or "-"
    else:
        names = [b.get("name") for f in members for b in (f.binary_packages or []) if isinstance(b, dict) and b.get("name")]
        where = ", ".join(dict.fromkeys(names)) or "-"
    first = min(firsts) if firsts else None
    item = DigestItem(
        source=_group_key(key, rep)[0], ids=ids, package=getattr(rep, "source_package", None) or rep.package_name,
        version=rep.version, where=where, fix_status=(patched[0] if patched else rep).fix_status,
        fix_version=(patched[0] if patched else rep).fix_version,
        cvss=max(float(f.severity_cvss_score) for f in members if f.severity_cvss_score is not None),
        kev=any(f.kev for f in members), first_seen=first, resolved_at=max(resolved) if resolved else None,
        new=first is not None and first >= since,
        fix_published=any(f.id in fix_ids for f in patched),
    )
    if sla_days is not None and first is not None:
        # core/sla.py ile AYNI kural (panelin SLA / gecikenler sayfalari): ilk gorulme gunu + tier gunu.
        today = today or dt.datetime.now(dt.timezone.utc).date()
        item.due = compute_due_date(kev=item.kev, cvss_score=item.cvss, first_seen_at=first, sla_days=sla_days)
        item.days_left = days_remaining(item.due, today)
        item.days_open = max((today - first.date()).days, 0)
    return item


def _match_ids(f: Any) -> set:
    """Eslestirme kimlikleri: CVE varsa YALNIZ CVE'ler. Dagitim duyurulari (DSA / DLA / USN / RHSA ...) birden cok
    CVE'yi kapsar; onlar uzerinden eslestirmek FARKLI zafiyetleri birlestirirdi."""
    ids = {f.canonical_vulnerability_id, *(f.aliases or [])}
    cves = {i for i in ids if i.upper().startswith("CVE-")}
    return cves or ids


def dedupe_items(key: str, findings: Sequence[Any], since: dt.datetime, fix_ids: set,
                 sla_days: Optional[Dict[str, int]] = None, today: Optional[dt.date] = None) -> List[DigestItem]:
    """Ayni zafiyet farkli veritabanlarinda farkli kimlikle (ör. GHSA-x ve PYSEC-y, ikisi de CVE-z) ayni pakette
    AYRI bulgu olarak gelebilir: ozet ve liste her zafiyeti BIR KEZ sayar. Ayni kaynak + paket + surum icinde
    kimlik ya da takma adlardan biri ortaksa ayni zafiyettir."""
    groups: Dict[tuple, List[Any]] = {}
    for f in findings:
        groups.setdefault(_group_key(key, f), []).append(f)
    out: List[DigestItem] = []
    for items in groups.values():
        clusters: List[tuple[set, List[Any]]] = []
        for f in items:
            ids = _match_ids(f)
            hit = [c for c in clusters if c[0] & ids]
            if hit:
                base = hit[0]
                for other in hit[1:]:
                    base[0].update(other[0])
                    base[1].extend(other[1])
                    clusters.remove(other)
                base[0].update(ids)
                base[1].append(f)
            else:
                clusters.append((set(ids), [f]))
        out += [_item(key, members, since, fix_ids, sla_days, today) for _ids, members in clusters]
    return out


def _scanned_source(key: str, model: Any) -> Any:
    """Kaynagi HALA taranan bulgular (haric tutulmamis / devre disi olmayan repo, imaj, sunucu). Digerleri artik
    taranmadigi icin hic kapanamaz; "Hala acik" sayisina girerse rapor gercekte olmayan bir acik gosterir."""
    if key == "repos":
        return model.repo_id.in_(select(Repository.github_repo_id).where(
            Repository.is_active.is_(True), Repository.scan_excluded.is_(False)))
    if key == "images":
        return model.image_digest.in_(select(Image.digest).where(Image.scan_excluded.is_(False)))
    return model.host_id.in_(select(Host.id).where(Host.enabled.is_(True)))


def category_items(
    session: Session, key: str, since: dt.datetime, patchable: bool, *,
    sla_days: Optional[Dict[str, int]] = None, today: Optional[dt.date] = None, access: AccessScope = FULL_ACCESS,
) -> Dict[str, List[DigestItem]]:
    """{'open': [...], 'closed': [...], 'stale': [...]}: ozet sayilari bu listelerden sayilir, ayrinti listesi de
    bunlari yazar. 'stale' = taramadan cikarilmis kaynaklarda kalan acik bulgular (sayilara girmez)."""
    model, event_model = _MODELS[key]
    sla_days = merged_sla_days(sla_days) if sla_days is not None else merged_sla_days(get_setting(session, SLA_DAYS_KEY))
    conds = [model.severity_cvss_score >= HIGH_CVSS_MIN, access.clause(model)]
    if patchable:
        conds.append(model.fix_status == PATCH_AVAILABLE)
    in_scope = _scanned_source(key, model)
    is_open = model.lifecycle_status.in_(OPEN_STATUSES)
    open_rows = session.execute(select(model).where(*conds, is_open, in_scope)).scalars().all()
    stale_rows = session.execute(select(model).where(*conds, is_open, ~in_scope)).scalars().all()
    closed_rows = session.execute(select(model).where(
        *conds, model.lifecycle_status == "RESOLVED", model.resolved_at >= since)).scalars().all()
    fix_ids = set(session.execute(select(event_model.finding_id).where(
        event_model.event_type == "FIX_AVAILABLE", event_model.created_at >= since)).scalars())
    closed = dedupe_items(key, closed_rows, since, set())
    for item in closed:
        item.new = item.fix_published = False
    return {"open": dedupe_items(key, open_rows, since, fix_ids, sla_days, today), "closed": closed,
            "stale": dedupe_items(key, stale_rows, since, set(), sla_days, today)}


def _high_counts(items: Dict[str, List[DigestItem]]) -> Dict[str, int]:
    opened = items["open"]
    overdue = [i for i in opened if i.overdue]
    return {
        "open": len(opened),
        "new": sum(1 for i in opened if i.new),
        "closed": len(items["closed"]),
        "fix_published": sum(1 for i in opened if i.fix_published),
        "critical": sum(1 for i in opened if i.critical),
        "kev": sum(1 for i in opened if i.kev),
        "overdue": len(overdue),
        "overdue_critical": sum(1 for i in overdue if i.critical),
        "due_soon": sum(1 for i in opened if i.due_soon),
        "max_overdue_days": max((i.overdue_days for i in overdue), default=0),
        "stale": len(items.get("stale") or ()),
    }


def primary_id(item: DigestItem) -> str:
    """Gosterilecek tek kimlik: ilk CVE, yoksa asil kimlik (GHSA / PYSEC / dagitim duyurusu)."""
    cves = [i for i in item.ids if i.upper().startswith("CVE-")]
    return (cves or item.ids or ["-"])[0]


def urgency_key(item: DigestItem) -> tuple:
    """En acil once: gecikmis > suresi dolmak uzere > suresi icinde; ayni grupta KEV > kritik > yuksek, sonra
    kalan gun (en cok geciken once) ve CVSS."""
    bucket = 0 if item.overdue else 1 if item.due_soon else 2
    tier = 0 if item.kev else 1 if item.critical else 2
    left = item.days_left if item.days_left is not None else 10 ** 6
    return (bucket, tier, left, -(item.cvss or 0), item.package, item.ids[0] if item.ids else "")


def plain(value: Any, limit: int = 120) -> str:
    """GUVENILMEYEN kaynak metni (repo / imaj / sunucu adi, kimlik) duz metne: kontrol karakteri (satir sonu dahil)
    temizlenir -- e-posta metninde sahte satir / bolum uretemez; uzunluk sinirlanir."""
    return _CTRL_RE.sub(" ", str(value if value is not None else "")).strip()[:limit] or "-"


def repos_checked(session: Session, since: dt.datetime) -> set:
    """Donem icinde durumu GitHub'dan dogrulanan repolar. Degismeyen repo yeniden taranmaz (ScanRun yok) ama
    kontrol edilmistir: PAT repolarinda tamamlanan repo_check isi, App repolarinda donem icinde calisan toplu
    HEAD yoklamasi (poll_loop heartbeat). Yalniz ScanRun'a bakmak "0 / N tarandi" gibi yanlis bir his verirdi."""
    ids = set(session.execute(select(ScanRun.repo_id).where(
        ScanRun.repo_id.is_not(None), ScanRun.started_at >= since, ScanRun.status != "failed")).scalars())
    ids |= set(session.execute(select(Job.repo_id).where(
        Job.job_type == "repo_check", Job.status == "done", Job.repo_id.is_not(None), Job.updated_at >= since)).scalars())
    beat = session.get(SystemHeartbeat, "poll_loop")
    if beat is not None and _aware(beat.last_success_at) >= since:
        # GitHub baglantisi repolari da App repolari gibi toplu HEAD sorgusuyla kontrol edilir (2026-12-11).
        ids |= set(session.execute(select(Repository.github_repo_id).where(
            Repository.discovered_via.in_(("github_app", "connection")))).scalars())
    return ids


def _repo_last_check(session: Session) -> Optional[dt.datetime]:
    candidates = [
        session.execute(select(func.max(ScanRun.started_at)).where(ScanRun.repo_id.is_not(None))).scalar_one(),
        session.execute(select(func.max(Job.updated_at)).where(
            Job.job_type == "repo_check", Job.status == "done")).scalar_one(),
    ]
    values = [_aware(v) for v in candidates if v is not None]
    return max(values) if values else None


def _scanned(session: Session, since: dt.datetime, *, images: bool, servers: bool) -> Dict[str, Dict[str, Any]]:
    """Kaynak basina {'scanned': donemde taranan, 'total': taramaya dahil, 'last': son tarama ani}."""
    out: Dict[str, Dict[str, Any]] = {}
    active_repos = set(session.execute(select(Repository.github_repo_id).where(
        Repository.is_active.is_(True), Repository.scan_excluded.is_(False))).scalars())
    out["repos"] = {
        "total": len(active_repos),
        "scanned": len(active_repos & repos_checked(session, since)),
        "last": _repo_last_check(session),
    }
    if images:
        out["images"] = {
            "total": session.execute(select(func.count()).select_from(Image).where(Image.scan_excluded.is_(False))).scalar_one(),
            "scanned": session.execute(select(func.count()).select_from(Image).where(
                Image.scan_excluded.is_(False), Image.last_matched_at >= since)).scalar_one(),
            "last": session.execute(select(func.max(Image.last_matched_at))).scalar_one(),
        }
    if servers:
        out["servers"] = {
            "total": session.execute(select(func.count()).select_from(Host).where(Host.enabled.is_(True))).scalar_one(),
            "scanned": session.execute(select(func.count(func.distinct(HostScan.host_id))).where(
                HostScan.started_at >= since, HostScan.status.in_(_OK_HOST_SCANS))).scalar_one(),
            "last": session.execute(select(func.max(HostScan.started_at)).where(HostScan.status.in_(_OK_HOST_SCANS))).scalar_one(),
        }
    return out


def _scanned_keys(*, images: bool, servers: bool) -> Dict[str, Dict[str, Any]]:
    keys: Dict[str, Dict[str, Any]] = {"repos": {}}
    if images:
        keys["images"] = {}
    if servers:
        keys["servers"] = {}
    return keys


def source_names(session: Session, key: str, sources: Any) -> Dict[Any, str]:
    """Kaynak kimligi -> okunur ad (repo: org/ad, imaj: referans + kisa digest, sunucu: host adi). IP yazilmaz."""
    sources = {s for s in sources if s is not None}
    if not sources:
        return {}
    if key == "repos":
        return dict(session.execute(select(Repository.github_repo_id, Repository.full_name)
                                    .where(Repository.github_repo_id.in_(sources))).all())
    if key == "images":
        labels = image_labels(session, sorted(sources))
        return {d: f"{labels[d]} ({d[7:19]})" if d in labels else d[:19] for d in sources}
    return dict(session.execute(select(Host.id, Host.hostname).where(Host.id.in_(sources))).all())


def scanned_sources(session: Session, since: dt.datetime, *, images: bool, servers: bool) -> Dict[str, List[Dict[str, Any]]]:
    """Taramaya dahil HER kaynak (ozetteki "x / y" sayilarinin ayrintisi): {kategori: [{'id', 'name', 'last'
    (son kontrol / tarama, aware | None), 'checked' (donem icinde kontrol edildi mi)}]}."""
    out: Dict[str, List[Dict[str, Any]]] = {"repos": []}
    last_scan = dict(session.execute(select(ScanRun.repo_id, func.max(ScanRun.started_at))
                                     .where(ScanRun.repo_id.is_not(None)).group_by(ScanRun.repo_id)).all())
    last_check = dict(session.execute(select(Job.repo_id, func.max(Job.updated_at)).where(
        Job.job_type == "repo_check", Job.status == "done", Job.repo_id.is_not(None)).group_by(Job.repo_id)).all())
    checked = repos_checked(session, since)
    for repo_id, name in session.execute(select(Repository.github_repo_id, Repository.full_name).where(
            Repository.is_active.is_(True), Repository.scan_excluded.is_(False)).order_by(Repository.full_name)).all():
        times = [_aware(t) for t in (last_scan.get(repo_id), last_check.get(repo_id)) if t is not None]
        out["repos"].append({"id": repo_id, "name": name, "last": max(times) if times else None,
                             "checked": repo_id in checked})
    if images:
        out["images"] = []
        imgs = session.execute(select(Image).where(Image.scan_excluded.is_(False)).order_by(Image.created_at)).scalars().all()
        labels = image_labels(session, [i.digest for i in imgs])
        for img in imgs:
            last = _aware(img.last_matched_at)
            name = f"{labels[img.digest]} ({img.digest[7:19]})" if img.digest in labels else img.digest[:19]
            out["images"].append({"id": img.digest, "name": name, "last": last,
                                  "checked": last is not None and last >= since})
    if servers:
        out["servers"] = []
        last_host = dict(session.execute(select(HostScan.host_id, func.max(HostScan.started_at)).where(
            HostScan.status.in_(_OK_HOST_SCANS)).group_by(HostScan.host_id)).all())
        for host_id, hostname in session.execute(select(Host.id, Host.hostname).where(Host.enabled.is_(True))
                                                 .order_by(Host.hostname)).all():
            last = _aware(last_host.get(host_id))
            out["servers"].append({"id": host_id, "name": hostname, "last": last,
                                   "checked": last is not None and last >= since})
    return out


def failed_repo_scans(session: Session, since: dt.datetime) -> Dict[int, str]:
    """{repo_id: durum}: donemde taramasi basarisiz / kismi olan VE sonrasinda basarili taranmamis repolar.
    Yalniz repo taramalari (repo_id dolu): sunucu / imaj eslestirme kayitlari "repo" sayilmaz; sonradan duzelen
    hata (ör. yeniden baslatma sirasinda yarida kalan tur) uyari olarak kalmaz (2026-12-09 lab bulgusu)."""
    latest: Dict[int, tuple] = {}
    for repo_id, status, started in session.execute(
        select(ScanRun.repo_id, ScanRun.status, ScanRun.started_at)
        .where(ScanRun.repo_id.is_not(None), ScanRun.started_at >= since).order_by(ScanRun.started_at)
    ).all():
        latest[repo_id] = (status, started)
    return {repo_id: status for repo_id, (status, _s) in latest.items() if status in ("failed", "partial")}


def failed_host_scans(session: Session, since: dt.datetime) -> Dict[int, str]:
    """{host_id: 'collect_failed' | 'failed'}: donemdeki SON taramasi basarisiz olan sunucular (toplama ya da
    eslestirme). Sonradan basariyla tekrarlanan tarama uyari olarak kalmaz."""
    latest: Dict[int, str] = {}
    for host_id, status in session.execute(
        select(HostScan.host_id, HostScan.status).where(HostScan.started_at >= since).order_by(HostScan.started_at)
    ).all():
        latest[host_id] = status
    return {host_id: status for host_id, status in latest.items() if status in ("collect_failed", "failed")}


_SOURCE_KIND = {"repos": "repo", "images": "image", "servers": "host"}


def _scoped_scanned(sources: Dict[str, List[Dict[str, Any]]], full: Dict[str, Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """Sahip ozeti: "x / y tarandi" sayilari yalniz kendi kaynaklarindan (kaynak satirlariyla ayni kural)."""
    out: Dict[str, Dict[str, Any]] = {}
    for key in full:
        rows = sources.get(key, [])
        lasts = [r["last"] for r in rows if r["last"] is not None]
        out[key] = {"total": len(rows), "scanned": sum(1 for r in rows if r["checked"]),
                    "last": max(lasts) if lasts else None}
    return out


def digest_counts(
    session: Session, since: dt.datetime, *, images: bool, servers: bool, scope: str = "all",
    now: Optional[dt.datetime] = None, access: AccessScope = FULL_ACCESS,
) -> Dict[str, Any]:
    """{'repos': {...}, 'images': {...}|None, 'servers': {...}|None, 'scanned': {...}, 'not_scanned': {...},
    'since', 'now', 'scope'}. Kapali kategori None: taranmayan alan "0 acik" gibi gosterilmez ('taranamayan != temiz').
    `access`: kaynak sahibine giden ozet yalniz onun kaynaklarini kapsar (core/access.py); varsayilan = her sey."""
    patchable = scope == "patchable"
    now = now or dt.datetime.now(dt.timezone.utc)
    sla_days = merged_sla_days(get_setting(session, SLA_DAYS_KEY))
    wanted = {"repos": True, "images": images, "servers": servers}
    items = {key: category_items(session, key, since, patchable, sla_days=sla_days, today=now.date(), access=access)
             for key, on in wanted.items() if on}
    counts: Dict[str, Any] = {key: _high_counts(items[key]) if key in items else None for key in wanted}
    counts["items"] = items  # ayrinti listesi (core/digest_report.py) ayni kayitlari yazar: sayilar birebir tutar
    failed_repos = failed_repo_scans(session, since)
    not_scanned: Dict[str, int] = {"repo_scans": sum(1 for r in failed_repos if access.can_repo(r))}
    if servers:
        failed_hosts = {h: st for h, st in failed_host_scans(session, since).items() if access.can_host(h)}
        not_scanned["host_collections"] = sum(1 for status in failed_hosts.values() if status == "collect_failed")
        not_scanned["host_matches"] = sum(1 for status in failed_hosts.values() if status == "failed")
    if images:
        not_scanned["containers"] = session.execute(
            select(func.count()).select_from(ImageInstance)
            .where(ImageInstance.running.is_(True), ImageInstance.platform_digest.is_(None), access.clause(ImageInstance))
        ).scalar_one()
    counts["not_scanned"] = not_scanned
    counts["since"] = since
    counts["now"] = now
    counts["scope"] = scope
    counts["sla_days"] = sla_days
    counts["owner_scope"] = not access.unrestricted
    counts["access"] = access  # ayrinti listesi (core/digest_report.py) ayni kapsami uygular
    # E-posta metni kaynak basina satir yazar: taranan her kaynak + bulgusu olup artik taranmayan kaynaklarin adlari.
    sources = scanned_sources(session, since, images=images, servers=servers)
    if access.unrestricted:
        counts["scanned"] = _scanned(session, since, images=images, servers=servers)
    else:
        sources = {key: [r for r in rows if access.allows(_SOURCE_KIND[key], r["id"])] for key, rows in sources.items()}
        counts["scanned"] = _scoped_scanned(sources, _scanned_keys(images=images, servers=servers))
    counts["sources"] = sources
    names: Dict[str, Dict[Any, str]] = {}
    for key, parts in items.items():
        known = {src["id"]: src["name"] for src in counts["sources"].get(key, [])}
        missing = {i.source for rows in parts.values() for i in rows} - set(known)
        known.update(source_names(session, key, missing))
        names[key] = known
    counts["names"] = names
    return counts


# ---- metinler: e-posta govdesi (isimli) + Teams (yalniz sayi) -------------------------------------------------

_SCANNED_VERB = {"repos": "kontrol edildi", "images": "eşleştirildi", "servers": "toplandı"}


OWNER_NOTE = "yalnız sorumlu olduğunuz kaynaklar"


def _scope_line(scope: str, owner: bool = False) -> str:
    note = f" ({OWNER_NOTE.capitalize()}.)" if owner else ""
    if scope == "patchable":
        return f"Kapsam: CVSS {HIGH_CVSS_MIN:g} ve üzeri, yaması yayımlanmış açıklar.{note}"
    return f"Kapsam: CVSS {HIGH_CVSS_MIN:g} ve üzeri açıklar.{note}"


def _header_lines(counts: Dict[str, Any], tz_name: str) -> List[str]:
    since, now = counts.get("since"), counts.get("now")
    lines = []
    if now is not None:
        lines.append(f"Rapor zamanı: {fmt_time(now, tz_name)} ({tz_label(tz_name)})")
    if since is not None and now is not None:
        lines.append(f"Kapsanan dönem: {fmt_time(since, tz_name)} – {fmt_time(now, tz_name)}")
    lines.append(_scope_line(counts.get("scope", "all"), bool(counts.get("owner_scope"))))
    return lines


def totals(counts: Dict[str, Any]) -> Dict[str, int]:
    """Acik kategorilerin toplamlari (ozetin "Dikkat gerektirenler" bolumu ve konu satiri)."""
    parts = [counts[key] for key in CATEGORY_LABELS if counts.get(key) is not None]
    out = {k: sum(p.get(k, 0) for p in parts) for k in (
        "open", "new", "closed", "critical", "kev", "overdue", "overdue_critical", "due_soon", "stale",
        "fix_published")}
    out["max_overdue_days"] = max((p.get("max_overdue_days", 0) for p in parts), default=0)
    return out


def digest_subject(counts: Dict[str, Any], as_of: dt.date) -> str:
    """Konu satiri gelen kutusunda aciliyeti tasir: kritik acik hedef sureyi astiysa [ACİL], baska bir acik
    astiysa [DİKKAT]. Gecikme yoksa sade baslik (her gun "acil" yazan rapor dikkat cekmez)."""
    t = totals(counts)
    base = f"Günlük güvenlik özeti ({as_of.isoformat()})"
    if t["overdue_critical"]:
        return f"[ACİL] {t['overdue_critical']} kritik açık hedef kapanma süresini aştı – {base}"
    if t["overdue"]:
        return f"[DİKKAT] {t['overdue']} açık hedef kapanma süresini aştı – {base}"
    return base


def _sla_text(sla_days: Optional[Dict[str, int]]) -> str:
    sla = merged_sla_days(sla_days)
    return (f"Hedef kapanma süreleri: KEV {sla['kev']} gün · CVSS 9+ {sla['cvss_9']} gün · "
            f"CVSS 7+ {sla['cvss_7']} gün (ilk görülmeden itibaren)")


def _sla_line(sla_days: Optional[Dict[str, int]]) -> str:
    return "  " + _sla_text(sla_days)


def _attention_lines(counts: Dict[str, Any]) -> List[str]:
    """En ustteki bolum: okuyan once neyin acil oldugunu gorur. Sifirlar da yazilir: "gecikme yok" bilgisi de
    sistem durumu hakkinda dogru his verir."""
    t = totals(counts)
    lines = ["", "DİKKAT GEREKTİRENLER"]
    if t["overdue"]:
        crit = f", {t['overdue_critical']} tanesi kritik" if t["overdue_critical"] else ""
        lines.append(f"  !! Hedef kapanma süresini aşan açık: {t['overdue']}{crit} · en uzun gecikme: "
                     f"{t['max_overdue_days']} gün")
    else:
        lines.append("  Hedef kapanma süresini aşan açık yok.")
    if t["due_soon"]:
        lines.append(f"  Süresi {DUE_SOON_DAYS} gün içinde dolacak açık: {t['due_soon']}")
    lines.append(f"  Kritik açık (CVSS 9+ ya da aktif istismar edilen): {t['critical']}")
    lines.append(f"  Aktif istismar edildiği bilinen (CISA KEV): {t['kev']}")
    lines.append(_sla_line(counts.get("sla_days")))
    return lines


def _gap_text(counts: Dict[str, Any]) -> Optional[str]:
    ns = counts.get("not_scanned") or {}
    gaps = []
    if ns.get("repo_scans"):
        gaps.append(f"{ns['repo_scans']} repo taraması başarısız")
    if ns.get("host_collections"):
        gaps.append(f"{ns['host_collections']} sunucu toplaması başarısız")
    if ns.get("host_matches"):
        gaps.append(f"{ns['host_matches']} sunucu açık eşleştirmesi başarısız")
    if ns.get("containers"):
        gaps.append(f"{ns['containers']} çalışan container değerlendirilemedi")
    return ("Taranamadı (temiz sayılmaz): " + ", ".join(gaps)) if gaps else None


def _stale_text(counts: Dict[str, Any]) -> Optional[str]:
    stale = totals(counts)["stale"]
    if not stale:
        return None
    return (f"Taramadan çıkarılmış kaynaklarda kalan açık: {stale} (bu kaynaklar artık taranmadığı için "
            "yukarıdaki sayılara dahil değil)")


def _panel_link(panel_url: Optional[str]) -> Optional[str]:
    return f"{panel_url.rstrip('/')}/" if panel_url else None


def _teams_text(counts: Dict[str, Any], panel_url: Optional[str], tz_name: str) -> str:
    """Teams (dis hizmet) metni: YALNIZ sayi -- repo / paket / CVE / sunucu adi ASLA girmez (THREAT_MODEL 9)."""
    lines = _header_lines(counts, tz_name)
    lines += _attention_lines(counts)
    scanned = counts.get("scanned") or {}
    if scanned:
        lines += ["", "Taranan kaynaklar (dönem içinde)"]
        for key, label in CATEGORY_LABELS.items():
            part = scanned.get(key)
            if part is None:
                continue
            last = f" · son: {fmt_time(part['last'], tz_name)}" if part.get("last") else ""
            lines.append(f"  {label}: {part['scanned']} / {part['total']} {_SCANNED_VERB[key]}{last}")
    for key, label in CATEGORY_LABELS.items():
        part = counts.get(key)
        if part is None:
            continue
        lines += ["", label, f"  Hâlâ açık: {part['open']}"]
        if part.get("overdue"):
            lines.append(f"  Hedef süresi geçmiş: {part['overdue']}")
        if "new" in part:
            lines.append(f"  Yeni: {part['new']}")
        lines.append(f"  Kapanan: {part['closed']}")
        if part.get("fix_published"):
            lines.append(f"  Yaması yeni yayımlanan: {part['fix_published']}")
    for extra in (_gap_text(counts), _stale_text(counts)):
        if extra:
            lines += ["", extra]
    link = _panel_link(panel_url)
    if link:
        lines += ["", f"Panel: {link}"]
    return "\n".join(lines)


# -- e-posta govdesi (2026-12-09: sade duz metin + HTML; kullanici "cok karmasik, okunmuyor" dedi) --
#
# Iki bicim AYNI veriden uretilir: `critical_rows` (acil listesi) ve `_source_rows` (kaynak basina sayilar).
# HTML yalniz kurum ici e-postaya gider; tum degiskenler html.escape'ten gecer (kaynak adlari GUVENILMEZ).

_IMAGE_NAME_RE = re.compile(r"^(.*) \(([0-9a-f]{12})\)$")
_SCANNED_EMAIL_VERB = {"repos": "kontrol edildi", "images": "tarandı", "servers": "tarandı"}


@dataclass
class CriticalRow:
    """Acil listesinin bir satiri: ayni kaynakta ayni CVE birden cok pakette ise TEK satir (ör. imajda krb5'in 4
    kutuphanesi) -- okuyan icin tek acik, tek guncelleme. Sayilar (panel / Excel gibi) paket basina kalir."""
    key: str
    vuln: str
    source: str
    item: DigestItem
    packages: int = 1


def _source_name(counts: Dict[str, Any], key: str, source: Any) -> str:
    return plain((counts.get("names") or {}).get(key, {}).get(source) or source)


def critical_rows(counts: Dict[str, Any]) -> List[CriticalRow]:
    """Hedef suresi gecmis, suresi 2 gun icinde dolacak ya da kritik (KEV / CVSS 9+) acik bulgular, en acil once."""
    found = []
    for key in EMAIL_CATEGORY_ORDER:
        parts = (counts.get("items") or {}).get(key)
        if counts.get(key) is None or not parts:
            continue
        found += [(key, i) for i in parts["open"] if i.overdue or i.due_soon or i.critical]
    found.sort(key=lambda r: urgency_key(r[1]))
    merged: Dict[tuple, CriticalRow] = {}
    for key, item in found:
        vuln = plain(primary_id(item), 60)
        row = merged.get((key, item.source, vuln))
        if row is None:
            merged[(key, item.source, vuln)] = CriticalRow(key, vuln, _source_name(counts, key, item.source), item)
        else:
            row.packages += 1
    return list(merged.values())


def _status_text(item: DigestItem) -> str:
    if item.days_left is None:
        return "hedef tarih yok"
    if item.overdue:
        return f"{item.overdue_days} gün gecikti"
    if item.days_left == 0:
        return "süre bugün doluyor"
    return f"{item.days_left} gün kaldı"


def _source_rows(counts: Dict[str, Any], key: str) -> List[Dict[str, Any]]:
    """Kaynak basina sayilar: taranan her kaynak (bulgusuz olanlar dahil) + donemde bulgusu kapanan ama artik
    taranmayan kaynak. Sira: hala acigi cok olan once, sonra hareketi olan, sonra ad."""
    rows: Dict[Any, Dict[str, Any]] = {}
    for src in (counts.get("sources") or {}).get(key, []):
        rows[src["id"]] = {"name": plain(src["name"]), "checked": src["checked"], "scanned": True,
                           "open": 0, "overdue": 0, "new": 0, "closed": 0}
    parts = (counts.get("items") or {}).get(key) or {}

    def row(source: Any) -> Dict[str, Any]:
        if source not in rows:
            rows[source] = {"name": _source_name(counts, key, source), "checked": True, "scanned": False,
                            "open": 0, "overdue": 0, "new": 0, "closed": 0}
        return rows[source]

    for item in parts.get("open", []):
        r = row(item.source)
        r["open"] += 1
        r["overdue"] += int(item.overdue)
        r["new"] += int(item.new)
    for item in parts.get("closed", []):
        row(item.source)["closed"] += 1
    return sorted(rows.values(), key=lambda r: (-r["open"], -r["overdue"], -(r["new"] + r["closed"]), r["name"]))


def _source_note(r: Dict[str, Any]) -> Optional[str]:
    if not r["scanned"]:
        return "artık taranmıyor"
    if not r["checked"]:
        return "bu dönem taranmadı, temiz sayılmaz"
    return None


def _category_meta(counts: Dict[str, Any], key: str, tz_name: str) -> str:
    scanned = (counts.get("scanned") or {}).get(key) or {}
    if not scanned:
        return ""
    meta = f"{scanned['scanned']}/{scanned['total']} {_SCANNED_EMAIL_VERB[key]}"
    if scanned.get("last"):
        meta += f" · son tarama {fmt_time(scanned['last'], tz_name)}"
    return meta


def _period_text(counts: Dict[str, Any]) -> str:
    since, now = counts.get("since"), counts.get("now")
    if since is None or now is None:
        return ""
    hours = round((now - since).total_seconds() / 3600)
    return f"son {hours} saat"


def _scope_short(scope: str, owner: bool = False) -> str:
    note = f" · {OWNER_NOTE}" if owner else ""
    if scope == "patchable":
        return f"CVSS {HIGH_CVSS_MIN:g} ve üzeri, yaması yayımlanmış açıklar{note}"
    return f"CVSS {HIGH_CVSS_MIN:g} ve üzeri tüm açıklar{note}"


def _status_lines(counts: Dict[str, Any]) -> List[str]:
    t = totals(counts)
    lines = []
    if t["overdue"]:
        crit = f" ({t['overdue_critical']} kritik)" if t["overdue_critical"] else ""
        lines.append(f"{t['overdue']} açık{crit} hedef kapanma süresini geçti; en uzun gecikme {t['max_overdue_days']} gün.")
    else:
        lines.append("Hedef kapanma süresini geçen açık yok.")
    if t["due_soon"]:
        lines.append(f"{t['due_soon']} açığın süresi {DUE_SOON_DAYS} gün içinde doluyor.")
    if t["fix_published"]:
        lines.append(f"{t['fix_published']} açığın yaması bu dönem yayımlandı.")
    return lines


def _warnings(counts: Dict[str, Any]) -> List[str]:
    return [w for w in (_gap_text(counts), _stale_text(counts)) if w]


def _email_text(counts: Dict[str, Any], panel_url: Optional[str], tz_name: str,
                attachment_name: Optional[str]) -> str:
    t = totals(counts)
    now = counts.get("now")
    when = f"{fmt_time(now, tz_name)} ({tz_label(tz_name)})" if now is not None else ""
    period = _period_text(counts)
    lines = ["Günlük güvenlik özeti", " · ".join(p for p in (when, period) if p),
             f"Kapsam: {_scope_short(counts.get('scope', 'all'), bool(counts.get('owner_scope')))}", "", "DURUM"]
    lines += _status_lines(counts)
    lines.append(f"Açık: {t['open']} · Yeni: {t['new']} · Kapanan: {t['closed']}")

    rows = critical_rows(counts)
    lines += ["", "ACİL KAPATILMASI GEREKENLER"]
    if not rows:
        lines.append("Acil kapatılması gereken açık yok.")
    for r in rows[:CRITICAL_LIST_MAX]:
        cvss = f"CVSS {r.item.cvss:.1f}" if r.item.cvss is not None else "CVSS -"
        if r.item.kev:
            cvss += ", aktif istismar"
        source = r.source + (f" ({r.packages} paket)" if r.packages > 1 else "")
        lines.append(f"{r.vuln} · {source} · {cvss} · {_status_text(r.item)}")
    if len(rows) > CRITICAL_LIST_MAX:
        lines.append(f"… ve {len(rows) - CRITICAL_LIST_MAX} açık daha (tamamı ekte ve panelde).")

    for key in EMAIL_CATEGORY_ORDER:
        if counts.get(key) is None:
            continue
        meta = _category_meta(counts, key, tz_name)
        lines += ["", CATEGORY_TITLES[key] + (f" · {meta}" if meta else "")]
        srows = _source_rows(counts, key)
        if not srows:
            lines.append("Taramaya dahil kaynak yok.")
        for r in srows[:SOURCE_LIST_MAX]:
            late = f" ({r['overdue']} gecikmiş)" if r["overdue"] else ""
            note = _source_note(r)
            lines.append(f"{r['name']}: açık {r['open']}{late}, yeni {r['new']}, kapanan {r['closed']}"
                         + (f" – {note}" if note else ""))
        if len(srows) > SOURCE_LIST_MAX:
            lines.append(f"… ve {len(srows) - SOURCE_LIST_MAX} kaynak daha (panelde).")

    warnings = _warnings(counts)
    if warnings:
        lines += ["", "DİKKAT"] + warnings
    lines.append("")
    if attachment_name:
        lines.append(f"Tüm açıklar ekteki Excel dosyasında: {attachment_name}")
    link = _panel_link(panel_url)
    lines.append(f"Panel: {link}" if link else "Panel linki ayarlanmadı (panel → Bildirimler → Panel adresi).")
    lines.append(_sla_text(counts.get("sla_days")) + ".")
    return "\n".join(lines)


# -- HTML --

_C = {"text": "#111827", "muted": "#6B7280", "line": "#E5E7EB", "head": "#F3F4F6", "red": "#B91C1C",
      "red_bg": "#FDECEC", "amber": "#92400E", "amber_bg": "#FEF3C7", "green": "#166534", "green_bg": "#E8F5EC",
      "blue": "#1D4ED8"}
_FONT = "font-family:Segoe UI,Helvetica,Arial,sans-serif;"
_TD = f"padding:8px 10px;border-bottom:1px solid {_C['line']};vertical-align:top;"
_TH = f"padding:8px 10px;background:{_C['head']};color:{_C['muted']};font-size:12px;text-align:left;font-weight:600;"


def _e(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _pill(text: str, color: str, bg: str) -> str:
    return (f'<span style="display:inline-block;padding:2px 8px;border-radius:10px;background:{bg};color:{color};'
            f'font-size:12px;font-weight:600;white-space:nowrap;">{_e(text)}</span>')


def _card(label: str, value: int, color: str, bg: str) -> str:
    # Arka plan td'de (bgcolor): masaustu Outlook div arka planini her zaman cizmez.
    return (f'<td width="25%" bgcolor="{bg}" style="background:{bg};border:4px solid #ffffff;border-radius:8px;'
            f'padding:12px;text-align:center;"><div style="font-size:26px;font-weight:700;color:{color};">{value}</div>'
            f'<div style="font-size:12px;color:{_C["muted"]};">{_e(label)}</div></td>')


def _section(title: str, meta: str = "") -> str:
    meta_html = f' <span style="font-size:12px;font-weight:400;color:{_C["muted"]};">{_e(meta)}</span>' if meta else ""
    return (f'<div style="margin:24px 0 8px;font-size:16px;font-weight:700;color:{_C["text"]};">'
            f'{_e(title)}{meta_html}</div>')


def _name_html(name: str) -> str:
    """Imaj adi "nginx:1.24 (2e26275ed7a4)" -> ad + gri kisa digest (iki ayni etiketli imaj karismasin)."""
    m = _IMAGE_NAME_RE.match(name)
    if not m:
        return _e(name)
    return f'{_e(m.group(1))} <span style="color:{_C["muted"]};font-size:12px;">{_e(m.group(2))}</span>'


def _critical_html(rows: List[CriticalRow]) -> str:
    if not rows:
        return (f'<div style="padding:12px;background:{_C["green_bg"]};color:{_C["green"]};border-radius:8px;">'
                'Acil kapatılması gereken açık yok.</div>')
    out = [f'<table width="100%" cellpadding="0" cellspacing="0" style="border-collapse:collapse;font-size:14px;">',
           f'<tr><th width="24%" style="{_TH}">CVE</th><th width="38%" style="{_TH}">Kaynak</th>'
           f'<th width="14%" style="{_TH}">CVSS</th><th width="24%" style="{_TH}">Durum</th></tr>']
    for r in rows[:CRITICAL_LIST_MAX]:
        item = r.item
        kind = SOURCE_KIND[r.key] + (f" · {r.packages} paket" if r.packages > 1 else "")
        cvss = f"{item.cvss:.1f}" if item.cvss is not None else "-"
        if item.kev:
            cvss += "<br>" + _pill("aktif istismar", _C["red"], _C["red_bg"])
        if item.overdue:
            status = _pill(_status_text(item), _C["red"], _C["red_bg"])
        elif item.due_soon:
            status = _pill(_status_text(item), _C["amber"], _C["amber_bg"])
        else:
            status = f'<span style="color:{_C["muted"]};font-size:13px;">{_e(_status_text(item))}</span>'
        out.append(
            f'<tr><td style="{_TD}font-weight:600;white-space:nowrap;">{_e(r.vuln)}</td>'
            f'<td style="{_TD}">{_name_html(r.source)}<div style="color:{_C["muted"]};font-size:12px;">{_e(kind)}</div></td>'
            f'<td style="{_TD}white-space:nowrap;">{cvss}</td><td style="{_TD}">{status}</td></tr>')
    out.append("</table>")
    if len(rows) > CRITICAL_LIST_MAX:
        out.append(f'<div style="color:{_C["muted"]};font-size:13px;margin-top:6px;">… ve '
                   f'{len(rows) - CRITICAL_LIST_MAX} açık daha (tamamı ekte ve panelde).</div>')
    return "".join(out)


def _sources_html(counts: Dict[str, Any], key: str) -> str:
    rows = _source_rows(counts, key)
    if not rows:
        return f'<div style="color:{_C["muted"]};">Taramaya dahil kaynak yok.</div>'
    out = [f'<table width="100%" cellpadding="0" cellspacing="0" style="border-collapse:collapse;font-size:14px;">',
           f'<tr><th width="58%" style="{_TH}">Kaynak</th><th width="14%" style="{_TH}text-align:right;">Açık</th>'
           f'<th width="14%" style="{_TH}text-align:right;">Yeni</th>'
           f'<th width="14%" style="{_TH}text-align:right;">Kapanan</th></tr>']

    def num(value: int, strong: bool = False, color: Optional[str] = None) -> str:
        style = f"{_TD}text-align:right;"
        if not value:
            style += f"color:{_C['muted']};"
        elif color:
            style += f"color:{color};font-weight:600;"
        elif strong:
            style += "font-weight:600;"
        return f'<td style="{style}">{value}</td>'

    for r in rows[:SOURCE_LIST_MAX]:
        note = _source_note(r)
        extra = []
        if r["overdue"]:
            extra.append(_pill(f"{r['overdue']} gecikmiş", _C["red"], _C["red_bg"]))
        if note:
            extra.append(_pill(note, _C["amber"], _C["amber_bg"]))
        extra_html = f'<div style="margin-top:4px;">{" ".join(extra)}</div>' if extra else ""
        out.append(f'<tr><td style="{_TD}">{_name_html(r["name"])}{extra_html}</td>'
                   + num(r["open"], strong=True) + num(r["new"]) + num(r["closed"], color=_C["green"]) + "</tr>")
    out.append("</table>")
    if len(rows) > SOURCE_LIST_MAX:
        out.append(f'<div style="color:{_C["muted"]};font-size:13px;margin-top:6px;">… ve '
                   f'{len(rows) - SOURCE_LIST_MAX} kaynak daha (panelde).</div>')
    return "".join(out)


def _email_html(counts: Dict[str, Any], panel_url: Optional[str], tz_name: str,
                attachment_name: Optional[str]) -> str:
    t = totals(counts)
    now = counts.get("now")
    when = f"{fmt_time(now, tz_name)} ({tz_label(tz_name)})" if now is not None else ""
    sub = " · ".join(p for p in (when, _period_text(counts),
                                 _scope_short(counts.get("scope", "all"), bool(counts.get("owner_scope")))) if p)
    late_color, late_bg = (_C["red"], _C["red_bg"]) if t["overdue"] else (_C["green"], _C["green_bg"])
    parts = [
        # Masaustu Outlook max-width bilmez: sabit genislikli orta tablo (telefonda width:100% ile daralir).
        f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr><td align="center">'
        f'<table role="presentation" width="720" cellpadding="0" cellspacing="0" style="width:100%;max-width:720px;">'
        f'<tr><td style="{_FONT}color:{_C["text"]};padding:16px;text-align:left;">',
        f'<div style="font-size:22px;font-weight:700;">Günlük güvenlik özeti</div>',
        f'<div style="font-size:13px;color:{_C["muted"]};margin-top:4px;">{_e(sub)}</div>',
        '<table width="100%" cellpadding="0" cellspacing="0" style="margin-top:16px;"><tr>',
        _card("Süresi geçmiş", t["overdue"], late_color, late_bg),
        _card("Açık", t["open"], _C["text"], _C["head"]),
        _card("Yeni", t["new"], _C["amber"] if t["new"] else _C["text"], _C["amber_bg"] if t["new"] else _C["head"]),
        _card("Kapanan", t["closed"], _C["green"] if t["closed"] else _C["text"],
              _C["green_bg"] if t["closed"] else _C["head"]),
        "</tr></table>",
        f'<div style="margin-top:10px;font-size:14px;">{"<br>".join(_e(s) for s in _status_lines(counts))}</div>',
        _section("Acil kapatılması gerekenler"),
        _critical_html(critical_rows(counts)),
    ]
    for key in EMAIL_CATEGORY_ORDER:
        if counts.get(key) is not None:
            parts += [_section(CATEGORY_LABELS[key], _category_meta(counts, key, tz_name)), _sources_html(counts, key)]
    warnings = _warnings(counts)
    if warnings:
        parts.append(f'<div style="margin-top:24px;padding:12px;background:{_C["amber_bg"]};color:{_C["amber"]};'
                     f'border-radius:8px;font-size:14px;"><b>Dikkat</b><br>{"<br>".join(_e(w) for w in warnings)}</div>')
    footer = []
    link = _panel_link(panel_url)
    if link and link.startswith(("http://", "https://")):
        footer.append(f'<a href="{_e(link)}" style="display:inline-block;background:{_C["blue"]};color:#ffffff;'
                      f'text-decoration:none;padding:10px 18px;border-radius:6px;font-weight:600;">Panelde aç</a>')
    else:
        footer.append(f'<div style="color:{_C["muted"]};">Panel linki ayarlanmadı (panel → Bildirimler → Panel adresi).</div>')
    if attachment_name:
        footer.append(f'<div style="margin-top:10px;">Tüm açıklar ekteki Excel dosyasında: <b>{_e(attachment_name)}</b></div>')
    footer.append(f'<div style="margin-top:10px;font-size:12px;color:{_C["muted"]};">'
                  f'{_e(_sla_text(counts.get("sla_days")))}.</div>')
    parts.append(f'<div style="margin-top:28px;padding-top:16px;border-top:1px solid {_C["line"]};">{"".join(footer)}</div>')
    parts.append("</td></tr></table></td></tr></table>")
    return ('<!DOCTYPE html><html lang="tr"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1"></head>'
            f'<body style="margin:0;background:#ffffff;">{"".join(parts)}</body></html>')


def build_digest(
    counts: Dict[str, Any], as_of: Optional[dt.date] = None, panel_url: Optional[str] = None, *, tz_name: str = "UTC",
    attachment_name: Optional[str] = None,
) -> Dict[str, str]:
    """{'subject', 'body' (e-posta duz metin), 'html' (e-posta HTML), 'teams' (yalniz sayi)}."""
    now = counts.get("now")
    if as_of is None:
        as_of = (now.astimezone(_tz(tz_name)) if now is not None else dt.datetime.now(dt.timezone.utc)).date()
    return {"subject": digest_subject(counts, as_of),
            "body": _email_text(counts, panel_url, tz_name, attachment_name),
            "html": _email_html(counts, panel_url, tz_name, attachment_name),
            "teams": _teams_text(counts, panel_url, tz_name)}


# ---- ortak yardimci ----------------------------------------------------------------------------------------

def image_labels(session: Session, digests: List[str]) -> Dict[str, str]:
    """Digest -> okunur ad: once sunucuda calisan container'in imaj referansi (kesin), yoksa repodaki
    Dockerfile/compose referansi (yaklasik)."""
    labels: Dict[str, str] = {}
    if not digests:
        return labels
    for digest, ref in session.execute(
        select(ImageInstance.platform_digest, ImageInstance.image_ref)
        .where(ImageInstance.platform_digest.in_(digests)).order_by(ImageInstance.running.desc(), ImageInstance.id)
    ).all():
        labels.setdefault(digest, ref)
    missing = [d for d in digests if d not in labels]
    if missing:
        for digest, name in session.execute(
            select(RepoImageRef.platform_digest, RepoImageRef.image_name)
            .where(RepoImageRef.platform_digest.in_(missing), RepoImageRef.image_name.is_not(None))
            .order_by(RepoImageRef.is_current.desc(), RepoImageRef.id)
        ).all():
            labels.setdefault(digest, name)
    return labels
