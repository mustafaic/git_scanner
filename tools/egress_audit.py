"""A5: yakalanan dis trafigi denetler -- (1) yalniz izinli alan adlari, (2) isteklerin URL/baslik/govdesinde
sirket verisi (repo/paket/imaj/sunucu/container/dosya/kullanici adi) YOK; yalniz verinin sahibi olan hedefe
(kod barindirma -> repo adi, imaj registry'si -> imaj depo adi) izin verilir.

Yakalama: deploy/egress-audit/ (TLS araya giren proxy, SENTETIK isaret adlariyla; uretimde calistirilmaz).
Cikis kodu: 0 gecti, 1 ihlal ya da kapsam eksigi (denenmesi gereken hedef hic gorulmedi).

  python -m tools.egress_audit --flows flows.jsonl --spec audit-spec.json [--report rapor.md]"""

from __future__ import annotations

import argparse
import base64
import binascii
import json
import sys
import urllib.parse
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set


def needles(value: str) -> Dict[str, Set[str]]:
    """'plain': kucuk harfe cevrilmis metinde aranir; 'base64': ham metinde (buyuk/kucuk harf duyarli)."""
    lowered = value.lower()
    plain = {lowered, urllib.parse.quote(value, safe="").lower(), urllib.parse.quote(value).lower()}
    raw = value.encode("utf-8")
    encoded: Set[str] = set()
    for offset in range(3):  # deger daha uzun bir base64 blogunun ortasinda olabilir
        blob = base64.b64encode(b"\x00" * offset + raw).decode("ascii")
        core = blob[(offset * 8 + 5) // 6: ((offset + len(raw)) * 8) // 6]
        if len(core) >= 8:
            encoded.add(core)
    return {"plain": plain, "base64": encoded}


def request_text(flow: Dict[str, Any]) -> str:
    """Istegin disari tasidigi her sey (+ Basic kimlik basliginin cozulmus hali)."""
    parts = [str(flow.get("host", "")), str(flow.get("url", "")), str(flow.get("body", ""))]
    for name, value in (flow.get("headers") or {}).items():
        parts.append(f"{name}: {value}")
        if str(value).lower().startswith("basic "):
            try:
                parts.append(base64.b64decode(str(value)[6:], validate=True).decode("utf-8", "replace"))
            except (binascii.Error, ValueError):
                pass
    return "\n".join(parts)


def analyze(flows: Iterable[Dict[str, Any]], spec: Dict[str, Any]) -> Dict[str, Any]:
    allow = {d.lower() for d in spec["allowlist"]}
    may = {host.lower(): set(categories) for host, categories in spec.get("may_receive", {}).items()}
    marks = [(category, value, needles(value)) for category, values in spec["canaries"].items() for value in values]
    domains: Dict[str, Dict[str, Any]] = {}
    violations: List[Dict[str, str]] = []
    for flow in flows:
        host = str(flow.get("host", "")).lower()
        entry = domains.setdefault(host, {"requests": 0, "methods": set(), "names": set()})
        entry["requests"] += 1
        entry["methods"].add(str(flow.get("method", "")))
        if host not in allow:
            violations.append({"type": "domain_not_allowed", "host": host, "url": str(flow.get("url", ""))[:200]})
        text = request_text(flow)
        lowered = text.lower()
        for category, value, variants in marks:
            if not (any(n in lowered for n in variants["plain"]) or any(n in text for n in variants["base64"])):
                continue
            entry["names"].add(category)
            if category not in may.get(host, set()):
                violations.append({"type": "name_leak", "host": host, "category": category, "value": value,
                                   "url": str(flow.get("url", ""))[:200]})
    missing = [group for group in spec.get("must_reach", []) if not any(h in domains for h in group)]
    # Pozitif kontrol: izinli sizinti GORULMELI; yoksa tespit calismiyor ya da akis denenmemistir.
    blind = [f"{host}:{category}" for host, categories in spec.get("expected_names", {}).items() for category in categories
             if category not in domains.get(host.lower(), {}).get("names", set())]
    unique = [dict(t) for t in sorted({tuple(sorted(v.items())) for v in violations})]
    return {"domains": domains, "violations": unique, "missing_targets": missing, "blind_checks": blind,
            "passed": not unique and not missing and not blind}


def render(result: Dict[str, Any], flows_total: int) -> str:
    lines = [f"Sonuç: **{'GEÇTİ' if result['passed'] else 'KALDI'}** · istek: {flows_total} · "
             f"alan adı: {len(result['domains'])} · ihlal: {len(result['violations'])}", "",
             "| Alan adı | İstek | Yöntem | İstekte görülen ad sınıfı |", "|---|---|---|---|"]
    for host, entry in sorted(result["domains"].items()):
        lines.append(f"| `{host}` | {entry['requests']} | {', '.join(sorted(entry['methods']))} | "
                     f"{', '.join(sorted(entry['names'])) or 'yok'} |")
    if result["violations"]:
        lines += ["", "İhlaller:", ""] + [f"- `{json.dumps(v, ensure_ascii=False)}`" for v in result["violations"][:50]]
    if result["missing_targets"]:
        lines += ["", f"Denenmesi beklenip görülmeyen hedefler: {result['missing_targets']}"]
    if result["blind_checks"]:
        lines += ["", f"Pozitif kontrol başarısız (tespit görmedi): {result['blind_checks']}"]
    return "\n".join(lines) + "\n"


def load_flows(path: Path) -> List[Dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Audit captured egress traffic.")
    parser.add_argument("--flows", required=True, type=Path)
    parser.add_argument("--spec", required=True, type=Path)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args(argv)
    flows = load_flows(args.flows)
    result = analyze(flows, json.loads(args.spec.read_text(encoding="utf-8")))
    report = render(result, len(flows))
    if args.report:
        args.report.write_text(report, encoding="utf-8")
    print(report)
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
