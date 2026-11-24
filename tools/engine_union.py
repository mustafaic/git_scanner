#!/usr/bin/env python3
"""R1 olcum araci (INSAN calistirir, urun akisina GIRMEZ): ayni lockfile'lari
OSV-Scanner ve Trivy ile OFFLINE eslestirip "yalniz tek motorun buldugu"
benzersiz bulgulari raporlar. Karar kriteri (docs/MATCHING_SPIKE.md R1):
gercek repolarda yalniz-tek-motor GERCEK bulgu sayisi ve yanlis-pozitif orani.

Kullanim (repo dizinleri = o repodan cekilmis lockfile'larin bulundugu klasorler):
    python tools/engine_union.py --osv-bin osv-scanner --osv-db /path/osvdb \\
        --trivy-bin trivy --trivy-cache /path/trivy_cache  repoA_dir repoB_dir ...
    (--json cikti.json ile ham sonuc da yazilir; ag KULLANILMAZ: iki motor da offline bayrakli)

Ciktidaki her 'yalniz-X' satirini ELLE degerlendirin (advisory metni/aralik);
arac siniflandirmaz, yalnizca kumeler. Kumeleme: kayitlar (paket@surum) basina
ID ∪ alias kesisimiyle birlestirilir; OSV `related/upstream` alanlari osv-scanner
JSON'unda her zaman `aliases`a yansimaz -> sahte 'benzersiz' cikabilir (R1 yan bulgu 1).
"""

from __future__ import annotations

import argparse
import collections
import json
import os
import re
import subprocess
import sys
from typing import Any, Dict, Iterable, List, Set, Tuple

Record = Tuple[str, str, Set[str]]  # (normalize ad, surum, kimlik kumesi)


def norm_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def load_osv(doc: Dict[str, Any]) -> List[Record]:
    out: List[Record] = []
    for r in doc.get("results", []) or []:
        for pk in r.get("packages", []) or []:
            p = pk["package"]
            for v in pk.get("vulnerabilities", []) or []:
                out.append((norm_name(p["name"]), p["version"].lstrip("v"), {v["id"], *v.get("aliases", [])}))
    return out


def load_trivy(doc: Dict[str, Any]) -> List[Record]:
    out: List[Record] = []
    for r in doc.get("Results", []) or []:
        for v in r.get("Vulnerabilities", []) or []:
            out.append((norm_name(v["PkgName"]), v["InstalledVersion"].lstrip("v"), {v["VulnerabilityID"], *(v.get("VendorIDs") or [])}))
    return out


def cluster(records: Iterable[Record]) -> Dict[Tuple[str, str], List[Set[str]]]:
    by: Dict[Tuple[str, str], List[Set[str]]] = collections.defaultdict(list)
    for name, ver, ids in records:
        by[(name, ver)].append(set(ids))
    out = {}
    for key, lst in by.items():
        merged: List[Set[str]] = []
        for s in lst:
            s = set(s)
            for m in [m for m in merged if m & s]:
                merged.remove(m)
                s |= m
            merged.append(s)
        out[key] = merged
    return out


def compare(osv: List[Record], trivy: List[Record]) -> Dict[str, Any]:
    o, t = cluster(osv), cluster(trivy)
    both = 0
    only_osv: List[Dict[str, Any]] = []
    only_trivy: List[Dict[str, Any]] = []
    for key in set(o) | set(t):
        ocl, tcl = o.get(key, []), t.get(key, [])
        matched_t: Set[int] = set()
        for oc in ocl:
            hits = [i for i, tc in enumerate(tcl) if tc & oc]
            if hits:
                both += 1
                matched_t.update(hits)
            else:
                only_osv.append({"package": key[0], "version": key[1], "ids": sorted(oc)})
        for i, tc in enumerate(tcl):
            if i not in matched_t:
                only_trivy.append({"package": key[0], "version": key[1], "ids": sorted(tc)})
    prefixes = lambda items: dict(collections.Counter(i.split("-")[0] for it in items for i in it["ids"]))  # noqa: E731
    return {"both": both, "only_osv": only_osv, "only_trivy": only_trivy,
            "only_osv_id_prefixes": prefixes(only_osv), "only_trivy_id_prefixes": prefixes(only_trivy)}


def short(target: str) -> str:
    return os.path.basename(target.rstrip("/").rstrip("\\"))


def run_osv(binary: str, db: str, target: str) -> Dict[str, Any]:
    env = dict(os.environ, OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=db)
    p = subprocess.run([binary, "scan", "source", "--offline", "--offline-vulnerabilities", "--format", "json", target],
                       capture_output=True, env=env, timeout=900)
    if p.returncode not in (0, 1):
        raise RuntimeError(f"osv-scanner basarisiz (exit {p.returncode}) {target}: {p.stderr[-300:]!r}")
    return json.loads(p.stdout or b"{}")


def run_trivy(binary: str, cache: str, target: str) -> Dict[str, Any]:
    p = subprocess.run([binary, "fs", "--scanners", "vuln", "--skip-db-update", "--skip-java-db-update", "--skip-check-update",
                        "--skip-vex-repo-update", "--offline-scan", "--disable-telemetry", "--skip-version-check", "--no-progress",
                        "--quiet", "--format", "json", "--cache-dir", cache, target], capture_output=True, timeout=900)
    if p.returncode != 0:
        raise RuntimeError(f"trivy basarisiz (exit {p.returncode}) {target}: {p.stderr[-300:]!r}")
    return json.loads(p.stdout or b"{}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--osv-bin", required=True)
    ap.add_argument("--osv-db", required=True)
    ap.add_argument("--trivy-bin", required=True)
    ap.add_argument("--trivy-cache", required=True)
    ap.add_argument("--json", help="ham sonucu bu dosyaya yaz")
    ap.add_argument("targets", nargs="+", help="her biri bir repo (lockfile dizini)")
    args = ap.parse_args()

    results = {}
    tot = collections.Counter()
    print(f"{'hedef':40} {'ikisi':>6} {'yalniz OSV':>11} {'yalniz Trivy':>13}")
    for target in args.targets:
        cmp_ = compare(load_osv(run_osv(args.osv_bin, args.osv_db, target)), load_trivy(run_trivy(args.trivy_bin, args.trivy_cache, target)))
        results[target] = cmp_
        tot.update(both=cmp_["both"], only_osv=len(cmp_["only_osv"]), only_trivy=len(cmp_["only_trivy"]))
        label = short(target)
        print(f"{label:40} {cmp_['both']:6d} {len(cmp_['only_osv']):11d} {len(cmp_['only_trivy']):13d}")
    print(f"{'TOPLAM':40} {tot['both']:6d} {tot['only_osv']:11d} {tot['only_trivy']:13d}")
    print("\nHer yalniz-tek-motor satirini ELLE degerlendirin (gercek benzersiz / yanlis pozitif):")
    for target, c in results.items():
        for side in ("only_osv", "only_trivy"):
            for it in c[side]:
                ids = ", ".join(it["ids"])
                print(f"  [{side}] {short(target)}: {it['package']}@{it['version']}  {ids}")
    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
