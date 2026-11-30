#!/usr/bin/env python3
"""core/data/eol.json'u HERKESE ACIK resmi veriden uretir. Ag erisimi YOK: dosyalar elle indirilir.

  curl -o debian.csv https://salsa.debian.org/debian/distro-info-data/-/raw/main/debian.csv
  curl -o ubuntu.csv https://salsa.debian.org/debian/distro-info-data/-/raw/main/ubuntu.csv
  curl -G -o rhel.json https://access.redhat.com/product-life-cycles/api/v1/products \
       --data-urlencode "name=Red Hat Enterprise Linux"
  python tools/generate_eol_table.py --debian debian.csv --ubuntu ubuntu.csv --rhel rhel.json --as-of YYYY-MM-DD

Tanim: UCRETSIZ/abonelikle standart guvenlik desteginin bittigi gun. Debian: LTS sonu (yoksa `eol`);
ELTS sayilmaz. Ubuntu: standart destek (`eol`); ESM/Pro sayilmaz. RHEL: Maintenance support sonu;
ELS eklentisi sayilmaz."""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import re
import sys
from pathlib import Path
from typing import Dict

OUT = Path(__file__).resolve().parents[1] / "core" / "data" / "eol.json"
SOURCES = {
    "debian": "https://salsa.debian.org/debian/distro-info-data/-/raw/main/debian.csv",
    "ubuntu": "https://salsa.debian.org/debian/distro-info-data/-/raw/main/ubuntu.csv",
    "rhel": "https://access.redhat.com/product-life-cycles/api/v1/products?name=Red+Hat+Enterprise+Linux",
}


# Lifecycle API'si emekli surumleri dondurmuyor (2026-12-01'de yalniz 8/9/10). Resmi emeklilik duyurulari:
RHEL_RETIRED = {
    "6": "2020-11-30",  # https://access.redhat.com/errata/RHBA-2020:5274
    "7": "2024-06-30",  # https://access.redhat.com/errata/RHBA-2024:4113
}


def _date(value: str) -> str:
    return dt.date.fromisoformat(value[:10]).isoformat()


def parse_debian(path: Path) -> Dict[str, str]:
    out: Dict[str, str] = {}
    with path.open(encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            version = (row.get("version") or "").strip()
            end = (row.get("eol-lts") or row.get("eol") or "").strip()
            if re.fullmatch(r"\d+", version) and end:
                out[version] = _date(end)
    return out


def parse_ubuntu(path: Path) -> Dict[str, str]:
    out: Dict[str, str] = {}
    with path.open(encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            version = (row.get("version") or "").split(" ")[0].strip()
            end = (row.get("eol") or "").strip()
            if re.fullmatch(r"\d+\.\d+", version) and end:
                out[version] = _date(end)
    return out


def parse_rhel(path: Path) -> Dict[str, str]:
    out: Dict[str, str] = {}
    doc = json.loads(path.read_text(encoding="utf-8"))
    for product in doc["data"]:
        if product["name"] != "Red Hat Enterprise Linux":
            continue
        for version in product["versions"]:
            for phase in version["phases"]:
                if (phase["name"] == "Maintenance support" and phase.get("end_date_format") == "date"
                        and re.fullmatch(r"\d+", version["name"])):
                    out[version["name"]] = _date(phase["end_date"])
    if out:  # API okunamadiysa arsiv tek basina 'basarili' sayilmasin
        for version_name, end in RHEL_RETIRED.items():
            out.setdefault(version_name, end)
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--debian", required=True, type=Path)
    parser.add_argument("--ubuntu", required=True, type=Path)
    parser.add_argument("--rhel", required=True, type=Path)
    parser.add_argument("--as-of", required=True, help="verinin indirildigi gun (YYYY-MM-DD)")
    parser.add_argument("--out", type=Path, default=OUT)
    args = parser.parse_args()
    table = {"debian": parse_debian(args.debian), "ubuntu": parse_ubuntu(args.ubuntu), "rhel": parse_rhel(args.rhel)}
    empty = [k for k, v in table.items() if not v]
    if empty:
        print(f"HATA: bos tablo: {', '.join(empty)}", file=sys.stderr)
        return 1
    args.out.parent.mkdir(parents=True, exist_ok=True)
    doc = {"as_of": _date(args.as_of), "sources": SOURCES, "end_of_support": table}
    args.out.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    print(f"{args.out}: " + ", ".join(f"{k}={len(v)}" for k, v in table.items()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
