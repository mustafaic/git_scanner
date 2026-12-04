"""A5: sunucu bulgu hattinin dogrulugunu dagitimin resmi verisine karsi olcer (YALNIZ degerlendirme araci;
urun eslestirmesi degildir). Debian: Security Tracker JSON, surum karsilastirmasi `dpkg --compare-versions`.
Ubuntu: Canonical OVAL, degerlendiren `oscap` (bu arac yalniz onun sonuc dosyasini okur).

Hat urun koduyla yurur: toplayici ciktisi -> SBOM -> Trivy + Grype -> birlesim -> kaynak paket gruplari.
Trivy/Grype/dpkg bulunan bir konteynerde (worker imaji) agsiz calisir:

  python -m tools.accuracy_report --tracker tracker.json --release bookworm --trivy-db /dbs/trivy --grype-db /dbs/grype
      --collector py=py.txt [--collector ...] --out sonuc.json
  python -m tools.accuracy_report --oval com.ubuntu.noble.cve.oval.xml --oval-results py=py-results.xml
      --collector py=py.txt --trivy-db ... --grype-db ... --out sonuc.json"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from collections import Counter
from functools import lru_cache
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from adapters.grype import parse_report as parse_grype, run_sbom_match as grype_match
from adapters.trivy_image import parse_vulnerability_report, run_sbom_match as trivy_match
from core.engine_union import group_by_source, merge_engines
from core.host_collector import build_host_sbom, filter_kernel_packages, mark_third_party, parse_collector_output
from core.sbom_dialect import PackageIndex, os_packages, to_grype_sbom

CVE_RE = re.compile(r"^CVE-\d{4}-\d+$")
Key = Tuple[str, str]  # (kaynak paket, CVE)


@lru_cache(maxsize=None)
def dpkg_older(installed: str, fixed: str) -> bool:
    result = subprocess.run(["dpkg", "--compare-versions", installed, "lt", fixed], capture_output=True, timeout=30)
    if result.returncode not in (0, 1) or result.stderr:
        raise ValueError(f"dpkg surum karsilastiramadi: {installed!r} {fixed!r}")
    return result.returncode == 0


def ground_truth(
    tracker: Dict[str, Any], release: str, sources: Iterable[Tuple[str, str]], older: Callable[[str, str], bool] = dpkg_older,
) -> Dict[str, Set[Key]]:
    """`sources`: kurulu (kaynak paket, kaynak surum). Siniflar: affected / unimportant / undetermined."""
    truth: Dict[str, Set[Key]] = {"affected": set(), "unimportant": set(), "undetermined": set()}
    for source, version in sources:
        for cve, entry in (tracker.get(source) or {}).items():
            info = (entry.get("releases") or {}).get(release)
            if not CVE_RE.match(cve) or not info:
                continue
            status = info.get("status")
            if status == "undetermined":
                truth["undetermined"].add((source, cve))
                continue
            if status == "resolved":
                fixed = info.get("fixed_version")
                if not fixed or fixed == "0" or not older(version, fixed):
                    continue
            elif status != "open":
                truth["undetermined"].add((source, cve))
                continue
            bucket = "unimportant" if info.get("urgency") == "unimportant" else "affected"
            truth[bucket].add((source, cve))
    # Ayni kaynagin iki kurulu surumunden biri etkileniyorsa etkilenmistir.
    truth["unimportant"] -= truth["affected"]
    truth["undetermined"] -= truth["affected"] | truth["unimportant"]
    return truth


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def oval_definitions(path: Path) -> Dict[str, Tuple[str, str, Dict[str, str]]]:
    """definition id -> (CVE, oncelik, {test_ref: criterion yorumu}). Baslik: 'CVE-x on Ubuntu ... - low'."""
    out: Dict[str, Tuple[str, str, Dict[str, str]]] = {}
    for _event, element in ET.iterparse(path):
        if _local(element.tag) != "definition":
            continue
        title = next((e.text or "" for e in element.iter() if _local(e.tag) == "title"), "")
        cve = title.split(" ", 1)[0]
        if element.get("class") == "vulnerability" and CVE_RE.match(cve):
            criteria = {e.get("test_ref", ""): e.get("comment", "") for e in element.iter() if _local(e.tag) == "criterion"}
            out[element.get("id", "")] = (cve, title.rsplit(" - ", 1)[-1].strip(), criteria)
        element.clear()
    return out


def oval_truth(definitions: Dict[str, Tuple[str, str, Dict[str, str]]], results: Path) -> Dict[str, Set[Key]]:
    """`oscap oval eval --results` ciktisi. Yalniz DOGRU cikan kaynak-paket kriterleri sayilir: cekirdek
    tanimlari konteyner disk goruntusunde 'not applicable' oldugu halde tanim 'true' gorunebilir.
    'might be affected' (yamasiz / incelenmemis) -> undetermined."""
    truth: Dict[str, Set[Key]] = {"affected": set(), "unimportant": set(), "undetermined": set()}
    inside = False
    for event, element in ET.iterparse(results, events=("start", "end")):
        tag = _local(element.tag)
        if tag == "results":
            inside = event == "start"
        if not inside or event != "end" or tag != "definition":
            continue
        entry = definitions.get(element.get("definition_id", ""))
        if entry and element.get("result") == "true":
            cve, priority, criteria = entry
            for node in element.iter():
                if _local(node.tag) != "criterion" or node.get("result") != "true":
                    continue
                source, marker, rest = criteria.get(node.get("test_ref", ""), "").partition(" source package in ")
                if not marker:
                    continue
                if "has been fixed" in rest:
                    truth["unimportant" if priority == "negligible" else "affected"].add((source, cve))
                else:
                    truth["undetermined"].add((source, cve))
        element.clear()
    truth["unimportant"] -= truth["affected"]
    truth["undetermined"] -= truth["affected"] | truth["unimportant"]
    return truth


def prediction_keys(source: str, vuln_id: str, aliases: Iterable[str]) -> Set[Key]:
    if CVE_RE.match(vuln_id):
        return {(source, vuln_id)}
    return {(source, a) for a in (aliases or []) if CVE_RE.match(a)}


def score(truth: Dict[str, Set[Key]], predicted: Set[Key]) -> Dict[str, Any]:
    affected = truth["affected"]
    ignored = truth["unimportant"] | truth["undetermined"]
    tp = predicted & affected
    fp = predicted - affected - ignored
    return {
        "truth": len(affected), "tp": len(tp), "fn": len(affected - predicted), "fp": len(fp),
        "precision": round(len(tp) / (len(tp) + len(fp)), 4) if tp or fp else None,
        "recall": round(len(tp) / len(affected), 4) if affected else None,
        "unimportant_truth": len(truth["unimportant"]), "unimportant_reported": len(predicted & truth["unimportant"]),
        "undetermined_reported": len(predicted & truth["undetermined"]),
    }


def explain(tracker: Dict[str, Any], release: str, key: Key) -> str:
    entry = (tracker.get(key[0]) or {}).get(key[1])
    if entry is None:
        return "izleyicide bu paket-CVE yok"
    info = (entry.get("releases") or {}).get(release)
    if info is None:
        return "bu surum icin kayit yok"
    if info.get("fixed_version") == "0":
        return "etkilenmiyor (fixed_version 0)"
    return f"status={info.get('status')} fixed={info.get('fixed_version')}"


def match_collector(raw: bytes, trivy_db: str, grype_db: str, work: Path) -> Dict[str, Any]:
    snap = parse_collector_output(raw)
    mark_third_party(snap)
    kept, ignored = filter_kernel_packages(snap)
    assessed = [p for p in kept if not p.third_party]
    sbom = build_host_sbom(snap, assessed)
    index = PackageIndex(os_packages(sbom))
    (work / "sbom.cdx.json").write_bytes(sbom)
    (work / "sbom.grype.json").write_bytes(to_grype_sbom(sbom) or b"")
    first = trivy_match("/usr/local/bin/trivy", str(work / "sbom.cdx.json"), trivy_db, 600)
    second = grype_match("/usr/local/bin/grype", str(work / "sbom.grype.json"), grype_db, 600)
    for name, result in (("trivy", first), ("grype", second)):
        if result.exit_code != 0:
            raise RuntimeError(f"{name} cikis {result.exit_code}: {result.stderr[-300:]!r}")
    grype = parse_grype(second.stdout)
    merged = merge_engines(parse_vulnerability_report(first.stdout).vulns, grype.vulns, index)
    return {
        "os": f"{snap.os_id} {snap.os_version_id}", "assessed": len(assessed), "third_party": len(kept) - len(assessed),
        "ignored_kernels": ignored, "sources": {(p.source_name, p.source_version) for p in os_packages(sbom)},
        "findings": group_by_source(merged, index),
    }


def evaluate(truth: Dict[str, Set[Key]], matched: Dict[str, Any], why: Callable[[Key], str],
             exclude: Set[str] = frozenset()) -> Dict[str, Any]:
    truth = {name: {k for k in keys if k[0] not in exclude} for name, keys in truth.items()}
    predicted: Dict[str, Set[Key]] = {"trivy": set(), "grype": set(), "union": set()}
    without_cve = 0
    for finding in matched["findings"]:
        if finding.source_package in exclude:
            continue
        keys = prediction_keys(finding.source_package, finding.vuln_id, finding.aliases)
        without_cve += not keys
        predicted["union"] |= keys
        for engine in finding.engines:
            if engine in predicted:
                predicted[engine] |= keys
    union = predicted["union"]
    false_positive = sorted(union - truth["affected"] - truth["unimportant"] - truth["undetermined"])
    false_negative = sorted(truth["affected"] - union)
    return {
        "engines": {name: score(truth, keys) for name, keys in predicted.items()},
        "findings_without_cve": without_cve,
        "fp_reasons": dict(Counter(why(k).split(" fixed=")[0] for k in false_positive)),
        "fp_by_source": dict(Counter(k[0] for k in false_positive).most_common(10)),
        "fp_examples": [[*k, why(k)] for k in false_positive[:15]],
        "fn_examples": [[*k, why(k)] for k in false_negative[:15]],
        "fn_by_source": dict(Counter(k[0] for k in false_negative).most_common(10)),
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Measure host finding accuracy against the Debian Security Tracker.")
    parser.add_argument("--tracker", type=Path, help="Debian Security Tracker JSON")
    parser.add_argument("--release", help="Debian kod adi (--tracker ile)")
    parser.add_argument("--oval", type=Path, help="Ubuntu CVE OVAL XML")
    parser.add_argument("--oval-results", action="append", default=[], help="ad=oscap_sonuc.xml (--oval ile)")
    parser.add_argument("--trivy-db", required=True)
    parser.add_argument("--grype-db", required=True)
    parser.add_argument("--collector", required=True, action="append", help="ad=toplayici_ciktisi")
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)
    if bool(args.tracker) == bool(args.oval) or (args.tracker and not args.release):
        parser.error("ya --tracker ile --release ya da --oval ile --oval-results verin")
    tracker = json.loads(args.tracker.read_text(encoding="utf-8")) if args.tracker else None
    definitions = oval_definitions(args.oval) if args.oval else None
    oval_files = dict(item.split("=", 1) for item in args.oval_results)
    results = {}
    for item in args.collector:
        name, _, path = item.partition("=")
        with tempfile.TemporaryDirectory() as work:
            matched = match_collector(Path(path).read_bytes(), args.trivy_db, args.grype_db, Path(work))
        if tracker is not None:
            truth = ground_truth(tracker, args.release, matched["sources"])
            why = lambda key: explain(tracker, args.release, key)  # noqa: E731
            scopes = {"all": frozenset(), "without_linux": frozenset({"linux"})}
        else:
            truth = oval_truth(definitions, Path(oval_files[name]))
            why = lambda key: "OVAL'de dogru cikan kriter yok"  # noqa: E731
            scopes = {"without_linux": frozenset({"linux"})}  # cekirdek OVAL'i calisan cekirdek ister
        results[name] = {k: matched[k] for k in ("os", "assessed", "third_party", "ignored_kernels")}
        for scope, exclude in scopes.items():
            results[name][scope] = evaluate(truth, matched, why, exclude)
        for scope in scopes:
            for engine, s in results[name][scope]["engines"].items():
                print(f"{name} {scope} {engine}: truth={s['truth']} tp={s['tp']} fn={s['fn']} fp={s['fp']} "
                      f"precision={s['precision']} recall={s['recall']}")
    args.out.write_text(json.dumps(results, indent=1, sort_keys=True), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
