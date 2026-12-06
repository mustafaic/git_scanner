"""Gunluk ozet bildirimi (e-posta + Teams).

Iki parca (2026-12-06 kullanici istegi: "tarama tarihi ve neler tarandigi onemli"):
  * `build_digest` -> kisa METIN: rapor zamani, kapsanan donem, taranan kaynak SAYILARI ve kategori basina
    CVSS >= 7 acik/yeni/kapanan sayilari. SADECE sayi: repo/paket/CVE/host adi ASLA girmez -- Teams'e (dis hizmet)
    de bu metin gider (docs/THREAT_MODEL.md madde 9).
  * Ayrinti listesi: core/digest_report.py (bu sayilarin arkasindaki bulgular, tek .md dosyasi, yalniz e-posta
    eki). Bildirimler sayfasindaki "E-posta bicimi" ayari eki acar/kapatir.

Kural panel sayfalariyla ayni: ACIK = OPEN/IN_PROGRESS/REOPENED (baseline dahil), KAPANAN = RESOLVED ve
`resolved_at` pencere icinde, YENI = `first_seen_at` pencere icinde ve hala acik. CVSS skoru olmayan bulgu 7+
sayilmaz. Ayni zafiyetin takma adli kayitlari (GHSA / PYSEC / CVE) bir kez sayilir (`dedupe_items`). Kapsam "patchable" ise (Bildirimler -> "Yalniz yamasi yayimlanmislar") yalniz fix_status =
PATCH_AVAILABLE bulgular sayilir; "yamasi yeni cikan" = pencere icinde FIX_AVAILABLE olayi alan acik bulgu."""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from core.models import (
    Finding, FindingEvent, Host, HostFinding, HostFindingEvent, HostScan, Image, ImageFinding, ImageFindingEvent,
    ImageInstance, RepoImageRef, Repository, ScanRun,
)

HIGH_CVSS_MIN = 7.0
OPEN_STATUSES = ("OPEN", "IN_PROGRESS", "REOPENED")
PATCH_AVAILABLE = "PATCH_AVAILABLE"
CATEGORY_LABELS = {"repos": "Repolar", "images": "Docker imajları", "servers": "Sunucular"}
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


def _item(key: str, members: List[Any], since: dt.datetime, fix_ids: set) -> DigestItem:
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
    return DigestItem(
        source=_group_key(key, rep)[0], ids=ids, package=getattr(rep, "source_package", None) or rep.package_name,
        version=rep.version, where=where, fix_status=(patched[0] if patched else rep).fix_status,
        fix_version=(patched[0] if patched else rep).fix_version,
        cvss=max(float(f.severity_cvss_score) for f in members if f.severity_cvss_score is not None),
        kev=any(f.kev for f in members), first_seen=first, resolved_at=max(resolved) if resolved else None,
        new=first is not None and first >= since,
        fix_published=any(f.id in fix_ids for f in patched),
    )


def _match_ids(f: Any) -> set:
    """Eslestirme kimlikleri: CVE varsa YALNIZ CVE'ler. Dagitim duyurulari (DSA / DLA / USN / RHSA ...) birden cok
    CVE'yi kapsar; onlar uzerinden eslestirmek FARKLI zafiyetleri birlestirirdi."""
    ids = {f.canonical_vulnerability_id, *(f.aliases or [])}
    cves = {i for i in ids if i.upper().startswith("CVE-")}
    return cves or ids


def dedupe_items(key: str, findings: Sequence[Any], since: dt.datetime, fix_ids: set) -> List[DigestItem]:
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
        out += [_item(key, members, since, fix_ids) for _ids, members in clusters]
    return out


def category_items(session: Session, key: str, since: dt.datetime, patchable: bool) -> Dict[str, List[DigestItem]]:
    """{'open': [...], 'closed': [...]}: ozet sayilari bu listelerden sayilir, ayrinti listesi de bunlari yazar."""
    model, event_model = _MODELS[key]
    conds = [model.severity_cvss_score >= HIGH_CVSS_MIN]
    if patchable:
        conds.append(model.fix_status == PATCH_AVAILABLE)
    open_rows = session.execute(select(model).where(*conds, model.lifecycle_status.in_(OPEN_STATUSES))).scalars().all()
    closed_rows = session.execute(select(model).where(
        *conds, model.lifecycle_status == "RESOLVED", model.resolved_at >= since)).scalars().all()
    fix_ids = set(session.execute(select(event_model.finding_id).where(
        event_model.event_type == "FIX_AVAILABLE", event_model.created_at >= since)).scalars())
    closed = dedupe_items(key, closed_rows, since, set())
    for item in closed:
        item.new = item.fix_published = False
    return {"open": dedupe_items(key, open_rows, since, fix_ids), "closed": closed}


def _high_counts(items: Dict[str, List[DigestItem]]) -> Dict[str, int]:
    return {
        "open": len(items["open"]),
        "new": sum(1 for i in items["open"] if i.new),
        "closed": len(items["closed"]),
        "fix_published": sum(1 for i in items["open"] if i.fix_published),
    }


def _scanned(session: Session, since: dt.datetime, *, images: bool, servers: bool) -> Dict[str, Dict[str, Any]]:
    """Kaynak basina {'scanned': donemde taranan, 'total': taramaya dahil, 'last': son tarama ani}."""
    out: Dict[str, Dict[str, Any]] = {}
    out["repos"] = {
        "total": session.execute(select(func.count()).select_from(Repository).where(
            Repository.is_active.is_(True), Repository.scan_excluded.is_(False))).scalar_one(),
        "scanned": session.execute(select(func.count(func.distinct(ScanRun.repo_id))).where(
            ScanRun.repo_id.is_not(None), ScanRun.started_at >= since, ScanRun.status != "failed")).scalar_one(),
        "last": session.execute(select(func.max(ScanRun.started_at)).where(ScanRun.repo_id.is_not(None))).scalar_one(),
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


def digest_counts(
    session: Session, since: dt.datetime, *, images: bool, servers: bool, scope: str = "all",
    now: Optional[dt.datetime] = None,
) -> Dict[str, Any]:
    """{'repos': {...}, 'images': {...}|None, 'servers': {...}|None, 'scanned': {...}, 'not_scanned': {...},
    'since', 'now', 'scope'}. Kapali kategori None: taranmayan alan "0 acik" gibi gosterilmez ('taranamayan != temiz')."""
    patchable = scope == "patchable"
    wanted = {"repos": True, "images": images, "servers": servers}
    items = {key: category_items(session, key, since, patchable) for key, on in wanted.items() if on}
    counts: Dict[str, Any] = {key: _high_counts(items[key]) if key in items else None for key in wanted}
    counts["items"] = items  # ayrinti listesi (core/digest_report.py) ayni kayitlari yazar: sayilar birebir tutar
    not_scanned: Dict[str, int] = {
        "repo_scans": session.execute(
            select(func.count()).select_from(ScanRun).where(ScanRun.status.in_(["failed", "partial"]), ScanRun.started_at >= since)
        ).scalar_one(),
    }
    if servers:
        not_scanned["host_collections"] = session.execute(
            select(func.count()).select_from(HostScan).where(HostScan.status == "collect_failed", HostScan.started_at >= since)
        ).scalar_one()
    if images:
        not_scanned["containers"] = session.execute(
            select(func.count()).select_from(ImageInstance)
            .where(ImageInstance.running.is_(True), ImageInstance.platform_digest.is_(None))
        ).scalar_one()
    counts["not_scanned"] = not_scanned
    counts["scanned"] = _scanned(session, since, images=images, servers=servers)
    counts["since"] = since
    counts["now"] = now or dt.datetime.now(dt.timezone.utc)
    counts["scope"] = scope
    return counts


# ---- kisa metin (e-posta govdesi + Teams) -------------------------------------------------------------------

_SCANNED_VERB = {"repos": "tarandı", "images": "eşleştirildi", "servers": "toplandı"}


def _scope_line(scope: str) -> str:
    if scope == "patchable":
        return f"Kapsam: CVSS {HIGH_CVSS_MIN:g} ve üzeri, yaması yayımlanmış açıklar."
    return f"Kapsam: CVSS {HIGH_CVSS_MIN:g} ve üzeri açıklar."


def _header_lines(counts: Dict[str, Any], tz_name: str) -> List[str]:
    since, now = counts.get("since"), counts.get("now")
    lines = []
    if now is not None:
        lines.append(f"Rapor zamanı: {fmt_time(now, tz_name)} ({tz_label(tz_name)})")
    if since is not None and now is not None:
        lines.append(f"Kapsanan dönem: {fmt_time(since, tz_name)} – {fmt_time(now, tz_name)}")
    lines.append(_scope_line(counts.get("scope", "all")))
    return lines


def build_digest(
    counts: Dict[str, Any], as_of: Optional[dt.date] = None, panel_url: Optional[str] = None, *, tz_name: str = "UTC",
) -> Dict[str, str]:
    """Sade metin: rapor zamani/donem, taranan kaynak sayilari, kategori basina acik/yeni/kapanan (CVSS >= 7).
    Taranamayan bir sey varsa tek uyari satiri eklenir (yoksa satir hic yok)."""
    now = counts.get("now")
    if as_of is None:
        as_of = (now.astimezone(_tz(tz_name)) if now is not None else dt.datetime.now(dt.timezone.utc)).date()
    lines = _header_lines(counts, tz_name)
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
        if "new" in part:
            lines.append(f"  Yeni: {part['new']}")
        lines.append(f"  Kapanan: {part['closed']}")
        if part.get("fix_published"):
            lines.append(f"  Yaması yeni yayımlanan: {part['fix_published']}")
    ns = counts.get("not_scanned") or {}
    gaps = []
    if ns.get("repo_scans"):
        gaps.append(f"{ns['repo_scans']} repo taraması başarısız")
    if ns.get("host_collections"):
        gaps.append(f"{ns['host_collections']} sunucu toplaması başarısız")
    if ns.get("containers"):
        gaps.append(f"{ns['containers']} çalışan container değerlendirilemedi")
    if gaps:
        lines += ["", "Taranamadı (temiz sayılmaz): " + ", ".join(gaps)]
    if panel_url:
        lines += ["", f"Panel: {panel_url.rstrip('/')}/"]
    return {"subject": f"Günlük güvenlik özeti ({as_of.isoformat()})", "body": "\n".join(lines)}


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
