#!/usr/bin/env python3
"""A1 kuru envanter raporu (Markdown, stdout ya da --output). Salt-okunur.

  docker compose run --rm orchestrator python tools/inventory_report.py > docs/INVENTORY_REPORT.md

DIKKAT: rapor sunucu adlari icerir (sirket verisi). docs/INVENTORY_REPORT.md git'e EKLENMEZ
(.gitignore). Paylasmak icin --anonymize."""

from __future__ import annotations

import argparse
import datetime as dt
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sqlalchemy import select  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402

from core.config import load_settings  # noqa: E402
from core.db import init_engine, session_scope  # noqa: E402
from core.eol import eol_status  # noqa: E402
from core.host_collector import CURRENT_COLLECTOR_VERSION  # noqa: E402
from core.models import Host, HostScan, ImageInstance  # noqa: E402

ORIGINS = ("registry_verified", "local_build", "registry_not_allowed", "registry_not_found", "registry_unverified", "pending", "unknown")
_UNSAFE = re.compile(r"[|`<>\[\]\r\n\t\x00-\x1f]")


def cell(value: Any) -> str:
    """Host kaynakli metin GUVENILMEYEN: Markdown/HTML yapisini bozacak karakterler atilir."""
    if value is None or value == "":
        return "-"
    return _UNSAFE.sub(" ", str(value))[:80]


def mib(value: Optional[int]) -> str:
    return "-" if value is None else f"{value / 1048576:.1f}"


def table(header: List[str], rows: List[List[str]]) -> List[str]:
    out = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    out += ["| " + " | ".join(r) + " |" for r in rows] or ["| " + " | ".join("-" for _ in header) + " |"]
    return out


def host_summary(session: Session, host: Host) -> Dict[str, Any]:
    scan = session.execute(
        select(HostScan).where(HostScan.host_id == host.id, HostScan.package_count.is_not(None)).order_by(HostScan.id.desc()).limit(1)
    ).scalar_one_or_none()
    instances = session.execute(
        select(ImageInstance).where(ImageInstance.host_id == host.id, ImageInstance.running.is_(True))).scalars().all()
    unique: Dict[str, ImageInstance] = {}
    for i in instances:
        unique.setdefault(i.image_id, i)
    return {"host": host, "scan": scan, "instances": instances, "unique": unique}


def build_report(session: Session, anonymize: bool = False, now: Optional[dt.datetime] = None) -> str:
    now = now or dt.datetime.now(dt.timezone.utc)
    hosts = session.execute(select(Host).order_by(Host.environment, Host.hostname)).scalars().all()
    data = [host_summary(session, h) for h in hosts]
    names = {h.id: (f"host-{n:02d}" if anonymize else cell(h.hostname)) for n, h in enumerate(hosts, 1)}

    inventory_rows, image_rows = [], []
    all_unique: Dict[str, ImageInstance] = {}
    for d in data:
        h, scan = d["host"], d["scan"]
        state, end = eol_status(h.os_id, h.os_version_id, now.date()) if h.os_id else ("-", None)
        duration = (scan.details or {}).get("duration_ms") if scan else None
        gate = (scan.gate_reason or scan.error) if scan else h.last_collect_error
        inventory_rows.append([
            names[h.id], cell(h.environment), cell(f"{h.os_id or '?'} {h.os_version_id or ''}".strip()),
            f"{state}" + (f" ({end})" if end else ""), cell(h.collector_version),
            cell(scan.package_count if scan else None), cell(scan.ignored_kernel_count if scan else None),
            cell(scan.third_party_count if scan else None), cell(duration),
            cell(round(scan.raw_bytes / 1024, 1) if scan and scan.raw_bytes else None), cell(gate),
        ])
        counts = {o: sum(1 for i in d["unique"].values() if i.origin == o) for o in ORIGINS}
        sizes = [i.size_bytes for i in d["unique"].values() if i.size_bytes is not None]
        image_rows.append([
            names[h.id], cell(h.runtime), cell(h.image_inventory_status), str(len(d["instances"])), str(len(d["unique"])),
            *[str(counts[o]) for o in ORIGINS], mib(sum(sizes) if sizes else None), mib(max(sizes) if sizes else None),
        ])
        for image_id, inst in d["unique"].items():
            if image_id not in all_unique or all_unique[image_id].size_bytes is None:
                all_unique[image_id] = inst

    sizes = [i.size_bytes for i in all_unique.values() if i.size_bytes is not None]
    collected = [d for d in data if d["scan"] is not None]
    eol_counts: Dict[str, int] = {}
    for d in collected:
        key = eol_status(d["host"].os_id, d["host"].os_version_id, now.date())[0]
        eol_counts[key] = eol_counts.get(key, 0) + 1
    os_counts: Dict[str, int] = {}
    for d in collected:
        key = f"{d['host'].os_id} {d['host'].os_version_id}"
        os_counts[key] = os_counts.get(key, 0) + 1
    outdated = sum(1 for h in hosts if h.collector_version is not None and h.collector_version < CURRENT_COLLECTOR_VERSION)

    lines = [
        "# INVENTORY_REPORT.md — Dry Inventory", "",
        f"Üretim zamanı (UTC): {now.strftime('%Y-%m-%d %H:%M')}. Kaynak: son envanter kayıtları. "
        "Zafiyet eşleştirmesi ve imaj çekimi YAPILMADI.", "",
        "## Summary", "",
        f"- Kayıtlı sunucu: {len(hosts)} · envanteri alınan: {len(collected)} · alınamayan: {len(hosts) - len(collected)}",
        f"- Destek durumu: " + (", ".join(f"{k}={v}" for k, v in sorted(eol_counts.items())) or "-"),
        f"- Eski toplayıcı: {outdated}",
        f"- Çalışan container: {sum(len(d['instances']) for d in data)} · benzersiz imaj: {len(all_unique)}",
        f"- Boyutu okunabilen benzersiz imaj: {len(sizes)} · toplam sıkıştırılmış: {mib(sum(sizes) if sizes else None)} MiB"
        f" · en büyük: {mib(max(sizes) if sizes else None)} MiB", "",
        "## Operating Systems", "",
        *table(["OS", "Sunucu"], [[cell(k), str(v)] for k, v in sorted(os_counts.items())]), "",
        "## Host Inventory", "",
        *table(["Sunucu", "Ortam", "OS", "Destek", "Toplayıcı", "Paket", "Eski kernel", "3. parti", "Süre ms", "Çıktı KiB", "Sorun"],
               inventory_rows), "",
        "## Running Images", "",
        "Kaynak sütunları host başına BENZERSİZ imaj sayısıdır. Boyut: registry manifestindeki sıkıştırılmış katman toplamı "
        "(yalnız `registry_verified` için bilinir).", "",
        *table(["Sunucu", "Runtime", "Envanter", "Container", "Benzersiz", *ORIGINS, "Toplam MiB", "En büyük MiB"], image_rows), "",
        "## Notes", "",
        "- Boş/eksik satır 'temiz' demek değildir: 'Sorun' ve 'Envanter' sütunlarına bakın.",
        "- `registry_not_allowed`: registry `IMAGE_REGISTRY_ALLOWLIST`'te değil; ağ çağrısı yapılmadı.",
        "- Rootless Podman container'ları görünmez.", "",
    ]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--anonymize", action="store_true", help="sunucu adlarini host-NN yap")
    parser.add_argument("--output", type=Path, help="dosyaya yaz (varsayilan stdout)")
    args = parser.parse_args()
    init_engine(load_settings().database_url)
    with session_scope() as session:
        report = build_report(session, args.anonymize)
    if args.output:
        args.output.write_text(report, encoding="utf-8")
    else:
        sys.stdout.write(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
