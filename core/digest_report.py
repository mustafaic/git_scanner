"""Gunluk ozetin AYRINTI LISTESI: tek Markdown dosyasi (2026-12-06 kullanici istegi).

Ozet metnindeki her sayinin arkasindaki kayitlar duz liste halinde: hangi kaynakta (repo / imaj / sunucu) hangi
acik, hangi paket, kurulu ve duzeltilmis surum. Ayni dosya hem insan tarafindan okunur hem bir yapay zeka
asistanina verilebilir.

  * Satirlar ozet sayilariyla AYNI kuralla secilir (core/digest.py: CVSS >= 7; kapsam "patchable" ise yalniz yamasi
    yayimlanmis olanlar). Bu yuzden "Hala acik" tablosunun satir sayisi = ozetteki "Hala acik" sayisi; "Durum"
    sutunundaki "Yeni" / "Yamasi yeni yayimlandi" isaretleri de ozetteki Yeni / Yamasi yeni yayimlanan sayilarina esit.
  * Satirlar ve sayilar AYNI listeden gelir (`digest_counts(...)["items"]`, core/digest.py): ayni zafiyetin farkli
    veritabanlarindaki kayitlari (GHSA / PYSEC / CVE) tek satirdir, diger kimlikleri "Diger kimlikler" sutununda.
  * IP adresi / SSH bilgisi YAZILMAZ (dosya dis bir AI hizmetine verilebilir). Hucre metni taranan sistemlerden
    gelir: kontrol karakteri ve tablo ayiricisi temizlenir."""

from __future__ import annotations

import datetime as dt
import re
from typing import Any, Dict, List, Optional, Sequence

from sqlalchemy import select
from sqlalchemy.orm import Session

from core.digest import (
    CATEGORY_LABELS, PATCH_AVAILABLE, _OK_HOST_SCANS, DigestItem, _aware, _scope_line, _tz, fmt_time, image_labels,
    tz_label,
)
from core.models import Host, HostScan, Image, ImageInstance, Repository, ScanRun

MAX_ROWS = 3000  # kategori ve tablo basina; fazlasi "panelde" notuyla kesilir
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]+")
FIX_TEXT = {
    "NO_FIX_YET": "henüz yok", "FIX_UNKNOWN": "bilinmiyor", "WONT_FIX": "düzeltilmeyecek",
    "CONSTRAINT_BLOCKED": "sürüm kısıtı engelliyor", "WORKAROUND": "geçici önlem var",
}
STATUS_NEW = "Yeni"
STATUS_FIX = "Yaması yeni yayımlandı"


def cell(value: Any, limit: int = 120) -> str:
    """Tablo hucresi: GUVENILMEYEN kaynak metni tabloyu / Markdown bicimini bozamaz."""
    text = _CTRL_RE.sub(" ", str(value if value is not None else "")).strip()[:limit]
    return text.replace("|", "\\|").replace("`", "'") or "-"


def _table(headers: Sequence[str], rows: Sequence[Sequence[Any]]) -> List[str]:
    out = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    out += ["| " + " | ".join(cell(c) for c in row) + " |" for row in rows[:MAX_ROWS]]
    if len(rows) > MAX_ROWS:
        out += ["", f"_… ve {len(rows) - MAX_ROWS} satır daha (panelde)._"]
    return out


def _ids(item: DigestItem) -> tuple[str, str]:
    """(gosterilecek CVE'ler ya da asil kimlik, diger kimlikler)."""
    cves = [i for i in item.ids if i.upper().startswith("CVE-")]
    main = cves or item.ids[:1]
    rest = [i for i in item.ids if i not in main]
    return ", ".join(main[:3]), ", ".join(rest[:4])


def _fix(item: Any) -> str:
    if item.fix_status == PATCH_AVAILABLE:
        return item.fix_version or "var (sürüm belirtilmemiş)"
    return FIX_TEXT.get(item.fix_status, item.fix_status or "-")


def _score(item: DigestItem) -> str:
    return f"{item.cvss:.1f}" if item.cvss is not None else "-"


def _sort_key(item: DigestItem) -> tuple:
    return (not item.kev, -(item.cvss or 0), item.package, item.ids[0])


def _status(item: DigestItem) -> str:
    return ", ".join(m for m, on in ((STATUS_NEW, item.new), (STATUS_FIX, item.fix_published)) if on)


# ---- kaynak adlari ------------------------------------------------------------------------------------------

def _source_names(session: Session, key: str, items: Sequence[DigestItem]) -> Dict[Any, str]:
    sources = {i.source for i in items}
    if not sources:
        return {}
    if key == "repos":
        return dict(session.execute(select(Repository.github_repo_id, Repository.full_name)
                                    .where(Repository.github_repo_id.in_(sources))).all())
    if key == "images":
        labels = image_labels(session, sorted(sources))
        return {d: f"{labels[d]} ({d[7:19]})" if d in labels else d[:19] for d in sources}
    return dict(session.execute(select(Host.id, Host.hostname).where(Host.id.in_(sources))).all())


_WHERE_HEADER = {"repos": "Dosya", "images": "Paket türü", "servers": "Kurulu paketler"}


# ---- veri ---------------------------------------------------------------------------------------------------

def _scanned_sources(session: Session, since: dt.datetime, *, images: bool, servers: bool,
                     tz_name: str) -> List[List[Any]]:
    """Ozetteki "Taranan kaynaklar" sayilarinin ayrintisi: kaynak, son tarama, donemde tarandi mi."""
    rows: List[List[Any]] = []
    last_repo = dict(session.execute(select(ScanRun.repo_id, ScanRun.started_at).where(ScanRun.repo_id.is_not(None))
                                     .order_by(ScanRun.repo_id, ScanRun.started_at)).all())
    ok_repo = set(session.execute(select(ScanRun.repo_id).where(
        ScanRun.repo_id.is_not(None), ScanRun.started_at >= since, ScanRun.status != "failed")).scalars())
    for repo_id, name in session.execute(select(Repository.github_repo_id, Repository.full_name).where(
            Repository.is_active.is_(True), Repository.scan_excluded.is_(False)).order_by(Repository.full_name)).all():
        rows.append([CATEGORY_LABELS["repos"], name, fmt_time(last_repo.get(repo_id), tz_name),
                     "evet" if repo_id in ok_repo else "hayır"])
    if images:
        imgs = session.execute(select(Image).where(Image.scan_excluded.is_(False)).order_by(Image.created_at)).scalars().all()
        labels = image_labels(session, [i.digest for i in imgs])
        for img in imgs:
            done = img.last_matched_at is not None and _aware(img.last_matched_at) >= since
            name = f"{labels[img.digest]} ({img.digest[7:19]})" if img.digest in labels else img.digest[:19]
            rows.append([CATEGORY_LABELS["images"], name, fmt_time(img.last_matched_at, tz_name), "evet" if done else "hayır"])
    if servers:
        last_host = dict(session.execute(select(HostScan.host_id, HostScan.started_at).where(
            HostScan.status.in_(_OK_HOST_SCANS)).order_by(HostScan.host_id, HostScan.started_at)).all())
        for host_id, hostname in session.execute(select(Host.id, Host.hostname).where(Host.enabled.is_(True))
                                                 .order_by(Host.hostname)).all():
            last = _aware(last_host.get(host_id))
            rows.append([CATEGORY_LABELS["servers"], hostname, fmt_time(last, tz_name),
                         "evet" if last is not None and last >= since else "hayır"])
    return rows


def _not_scanned(session: Session, since: dt.datetime, *, images: bool, servers: bool, tz_name: str) -> List[List[Any]]:
    """Ozetteki "Taranamadi" satirinin ayrintisi. IP yazilmaz."""
    rows: List[List[Any]] = []
    for name, started, status in session.execute(
        select(Repository.full_name, ScanRun.started_at, ScanRun.status)
        .join(Repository, Repository.github_repo_id == ScanRun.repo_id)
        .where(ScanRun.status.in_(["failed", "partial"]), ScanRun.started_at >= since).order_by(ScanRun.started_at)
    ).all():
        rows.append(["Repo taraması", name, fmt_time(started, tz_name), "başarısız" if status == "failed" else "kısmi"])
    if servers:
        for hostname, started in session.execute(
            select(Host.hostname, HostScan.started_at).join(Host, Host.id == HostScan.host_id)
            .where(HostScan.status == "collect_failed", HostScan.started_at >= since).order_by(HostScan.started_at)
        ).all():
            rows.append(["Sunucu toplaması", hostname, fmt_time(started, tz_name), "başarısız"])
    if images:
        for hostname, container, ref in session.execute(
            select(Host.hostname, ImageInstance.container_name, ImageInstance.image_ref)
            .join(Host, Host.id == ImageInstance.host_id)
            .where(ImageInstance.running.is_(True), ImageInstance.platform_digest.is_(None))
            .order_by(Host.hostname, ImageInstance.container_name)
        ).all():
            rows.append(["Çalışan container", f"{hostname} / {container}", "-", f"imaj değerlendirilemedi: {ref}"])
    return rows


# ---- dosya --------------------------------------------------------------------------------------------------

def digest_list_markdown(session: Session, counts: Dict[str, Any], *, tz_name: str = "UTC",
                         panel_url: Optional[str] = None) -> str:
    """`counts` = core.digest.digest_counts(...) ciktisi (ayni donem / kapsam / kategoriler)."""
    since, now, scope = counts["since"], counts["now"], counts.get("scope", "all")
    images, servers = counts.get("images") is not None, counts.get("servers") is not None
    lines = [
        f"# Günlük güvenlik özeti — ayrıntı listesi ({now.astimezone(_tz(tz_name)).date().isoformat()})", "",
        f"- Rapor zamanı: {fmt_time(now, tz_name)} ({tz_label(tz_name)})",
        f"- Kapsanan dönem: {fmt_time(since, tz_name)} – {fmt_time(now, tz_name)}",
        f"- {_scope_line(scope)}",
    ]
    if panel_url:
        lines.append(f"- Panel: {panel_url.rstrip('/')}/")
    lines += [
        "",
        "Bu dosya e-postadaki özet sayılarının ayrıntısıdır; her tablo satırı bir bulgudur. Değerler tarama "
        "anındaki tarayıcı verisidir: CVSS, KEV ve düzeltilmiş sürüm bilgisi kaynağından (NVD, GitHub Advisory, OSV, "
        "dağıtımın güvenlik sayfası) doğrulanmadan kesin kabul edilmemelidir.",
        "",
        "## Özet", "",
    ]
    data: Dict[str, Dict[str, List[DigestItem]]] = counts.get("items") or {}
    summary = [[label, counts[key]["open"], counts[key]["new"], counts[key]["closed"], counts[key]["fix_published"]]
               for key, label in CATEGORY_LABELS.items() if counts.get(key) is not None]
    lines += _table(["Kategori", "Hâlâ açık", "Yeni", "Kapanan", "Yaması yeni yayımlanan"], summary)

    scanned = _scanned_sources(session, since, images=images, servers=servers, tz_name=tz_name)
    lines += ["", "## Taranan kaynaklar", ""]
    lines += _table(["Tür", "Kaynak", "Son tarama", "Dönem içinde tarandı"], scanned) if scanned else ["Kayıtlı kaynak yok."]
    gaps = _not_scanned(session, since, images=images, servers=servers, tz_name=tz_name)
    if gaps:
        lines += ["", "## Taranamayanlar (temiz sayılmaz)", ""]
        lines += _table(["Ne", "Kaynak", "Zaman", "Durum"], gaps)

    for key, label in CATEGORY_LABELS.items():
        if key not in data:
            continue
        rows = data[key]
        everything = list(rows["open"]) + list(rows["closed"])
        names = _source_names(session, key, everything)
        lines += ["", f"## {label}", "", f"### Hâlâ açık ({len(rows['open'])})", ""]
        if not rows["open"]:
            lines.append("Açık bulgu yok.")
        groups: Dict[str, List[DigestItem]] = {}
        for item in rows["open"]:
            groups.setdefault(str(names.get(item.source) or item.source), []).append(item)
        for source in sorted(groups, key=lambda s: (-len(groups[s]), s)):
            fs = sorted(groups[source], key=_sort_key)
            lines += [f"#### {cell(source, 200)} — {len(fs)} açık", ""]
            lines += _table(
                ["CVE / Açık", "Diğer kimlikler", "Paket", "Kurulu sürüm", "Düzeltilmiş sürüm", "CVSS", "KEV", "Durum",
                 _WHERE_HEADER[key], "İlk görülme"],
                [[*_ids(i), i.package, i.version, _fix(i), _score(i), "evet" if i.kev else "-", _status(i), i.where,
                  fmt_time(i.first_seen, tz_name)] for i in fs])
            lines.append("")
        lines += [f"### Kapanan — dönem içinde ({len(rows['closed'])})", ""]
        if rows["closed"]:
            closed = sorted(rows["closed"], key=lambda i: (str(names.get(i.source) or ""), _sort_key(i)))
            lines += _table(
                ["Kaynak", "CVE / Açık", "Paket", "Sürüm", "CVSS", "Kapanma"],
                [[names.get(i.source) or i.source, _ids(i)[0], i.package, i.version, _score(i),
                  fmt_time(i.resolved_at, tz_name)] for i in closed])
        else:
            lines.append("Dönem içinde kapanan yok.")
    lines += ["", "---", "_Scanner Panel tarafından otomatik üretildi. IP adresi ve erişim bilgisi içermez._", ""]
    return "\n".join(lines)


def digest_list_filename(now: dt.datetime, tz_name: str) -> str:
    return f"guvenlik-ozeti-{now.astimezone(_tz(tz_name)).date().isoformat()}.md"
