"""A5 pilot: `pilot-check.sh sample` orneklerini toplama pencereleriyle birlestirir -> once / sirasinda / sonra.

Toplama penceresi panelin kaydindan: `host_scans.started_at` (ciktinin alindigi an) ve `details.duration_ms`.

  python -m tools.impact_report --samples samples.csv --host-id 3 [--skew 0]         (veritabanindan okur)
  python -m tools.impact_report --samples samples.csv --window 1767000000:12.5        (elle: bitis_epoch:sure_sn)

`--skew` = sunucu saati - panel saati (saniye)."""

from __future__ import annotations

import argparse
import datetime as dt
import math
import sys
from pathlib import Path
from typing import List, Optional, Tuple

FIELDS = ("load1", "load5", "iowait_pct")
Window = Tuple[float, float]  # (baslangic, bitis), sunucu saati
MAX_ROWS = 100_000


def parse_samples(text: str) -> Tuple[Optional[int], List[dict]]:
    cpus: Optional[int] = None
    rows: List[dict] = []
    for line in text.splitlines()[:MAX_ROWS]:
        if line.startswith("# secscan-pilot-sample"):
            tail = line.rpartition("cpus=")[2].strip()
            cpus = int(tail) if tail.isdigit() else None
            continue
        parts = line.strip().split(",")
        if len(parts) != 5:
            continue
        try:
            epoch, load1, load5, _load15, wait = (float(p) for p in parts)
        except ValueError:
            continue
        if all(math.isfinite(v) and v >= 0 for v in (epoch, load1, load5, wait)):
            rows.append({"epoch": epoch, "load1": load1, "load5": load5, "iowait_pct": wait})
    return cpus, sorted(rows, key=lambda r: r["epoch"])


def _stats(rows: List[dict]) -> Optional[dict]:
    if not rows:
        return None
    return {"n": len(rows), **{f: (sum(r[f] for r in rows) / len(rows), max(r[f] for r in rows)) for f in FIELDS}}


def phases(rows: List[dict], window: Window, interval: float, margin: float = 300.0) -> dict:
    """Bir ornek, [epoch-interval, epoch] araligini temsil eder. Pencereyle kesisen her ornek 'sirasinda'dir."""
    start, end = window
    during = [r for r in rows if r["epoch"] > start and r["epoch"] - interval < end]
    before = [r for r in rows if start - margin <= r["epoch"] <= start]
    after = [r for r in rows if end + interval <= r["epoch"] <= end + margin]
    return {"before": _stats(before), "during": _stats(during), "after": _stats(after)}


def render(rows: List[dict], windows: List[Window], cpus: Optional[int]) -> str:
    if len(rows) < 2:
        raise ValueError("ornek dosyasinda en az iki olcum gerekli")
    gaps = sorted(b["epoch"] - a["epoch"] for a, b in zip(rows, rows[1:]))
    interval = max(gaps[len(gaps) // 2], 1.0)
    lines = [f"Örnek: {len(rows)} (aralık ~{interval:.0f} sn) · CPU: {cpus or 'bilinmiyor'}", "",
             "| Toplama başlangıcı (UTC) | Süre sn | Evre | Örnek | load1 ort / en çok | load5 ort / en çok | iowait % ort / en çok |",
             "|---|---|---|---|---|---|---|"]
    covered = 0
    for window in windows:
        result = phases(rows, window, interval)
        covered += all(result.values())
        when = dt.datetime.fromtimestamp(window[0], dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        for key, label in (("before", "önce"), ("during", "sırasında"), ("after", "sonra")):
            s = result[key]
            cells = " | ".join(f"{s[f][0]:.2f} / {s[f][1]:.2f}" for f in FIELDS) if s else "— | — | —"
            lines.append(f"| {when} | {window[1] - window[0]:.1f} | {label} | {s['n'] if s else 0} | {cells} |")
    lines += ["", f"Üç evresi de örneklenmiş toplama: {covered} / {len(windows)}."]
    if covered < len(windows):
        lines.append("**Eksik evresi olan toplama için etki sonucu çıkarılamaz.** Örnekleme toplamadan en az 5 dakika önce "
                     "başlamalı, 5 dakika sonra bitmeli.")
    short = sum(1 for w in windows if w[1] - w[0] < interval)
    if short:
        lines.append(f"{short} toplama örnekleme aralığından kısa: 'sırasında' değerleri toplama dışı zamanı da içerir.")
    return "\n".join(lines) + "\n"


def windows_from_db(host_id: int, skew: float) -> List[Window]:
    from sqlalchemy import select

    from core.config import load_settings
    from core.db import init_engine, session_scope
    from core.models import HostScan

    init_engine(load_settings().database_url)
    with session_scope() as session:
        scans = session.execute(select(HostScan).where(HostScan.host_id == host_id).order_by(HostScan.id)).scalars().all()
        out = []
        for scan in scans:
            ms = (scan.details or {}).get("duration_ms")
            if isinstance(ms, (int, float)) and ms >= 0:
                end = scan.started_at.timestamp() + skew
                out.append((end - ms / 1000.0, end))
        return out


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Combine pilot samples with collection windows.")
    parser.add_argument("--samples", required=True, type=Path, help="pilot-check.sh sample ciktisi ('-' = stdin)")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--host-id", type=int)
    source.add_argument("--window", action="append", help="bitis_epoch:sure_sn (tekrarlanabilir)")
    parser.add_argument("--skew", type=float, default=0.0)
    args = parser.parse_args(argv)
    text = sys.stdin.read() if str(args.samples) == "-" else args.samples.read_text(encoding="utf-8", errors="replace")
    cpus, rows = parse_samples(text)
    if args.window:
        pairs = [w.split(":") for w in args.window]
        windows = [(float(end) + args.skew - float(secs), float(end) + args.skew) for end, secs in pairs]
    else:
        windows = windows_from_db(args.host_id, args.skew)
    # Ornekleme araligiyla hic ilgisi olmayan eski toplamalar rapora girmez.
    if rows:
        windows = [w for w in windows if w[1] >= rows[0]["epoch"] and w[0] <= rows[-1]["epoch"]]
    if not windows:
        print("örnekleme süresine denk gelen toplama yok", file=sys.stderr)
        return 1
    try:
        print(render(rows, windows, cpus), end="")
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
