"""K4: saklanan (Trivy lehcesi) CycloneDX envanterinin Grype lehcesine cevrilmesi ve paket sozlugu.

Trivy kaynak paketi YALNIZ kendi `aquasecurity:trivy:Src*` ozelliklerinden, Grype ise YALNIZ purl `upstream`
niteliginden okur (docs/MATCHING_SPIKE.md A0-3). Cevirici yalniz OS paketlerini (deb/rpm/apk) ve isletim
sistemi bilesenini aktarir: ikinci motorun kapsami OS paketleridir. SURUM KARSILASTIRMASI YAPILMAZ."""

from __future__ import annotations

import json
import urllib.parse
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

OS_PURL_PREFIXES = ("pkg:deb/", "pkg:rpm/", "pkg:apk/")


@dataclass(frozen=True)
class OsPackage:
    name: str
    version: str  # envanterdeki surum metni (epoch/release dahil olabilir)
    purl: str
    source_name: str
    source_version: str  # [epoch:]surum[-release]


def _props(component: Dict[str, Any]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for p in component.get("properties") or []:
        if isinstance(p, dict) and isinstance(p.get("name"), str) and isinstance(p.get("value"), str):
            out[p["name"].rsplit(":", 1)[-1]] = p["value"]
    return out


def _source(props: Dict[str, str], name: str, version: str) -> Tuple[str, str]:
    src, ver = props.get("SrcName"), props.get("SrcVersion")
    if not src or not ver:
        return name, version
    if props.get("SrcRelease"):
        ver = f"{ver}-{props['SrcRelease']}"
    if props.get("SrcEpoch") not in (None, "", "0") and ":" not in ver:
        ver = f"{props['SrcEpoch']}:{ver}"
    return src, ver


def _load(sbom: bytes) -> Dict[str, Any]:
    try:
        doc = json.loads(sbom.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"sbom_unparseable: {exc}"[:200]) from exc
    if not isinstance(doc, dict):
        raise ValueError("sbom_not_object")
    return doc


def _os_components(doc: Dict[str, Any]):
    for c in doc.get("components") or []:
        if isinstance(c, dict) and isinstance(c.get("purl"), str) and c["purl"].startswith(OS_PURL_PREFIXES):
            if isinstance(c.get("name"), str) and isinstance(c.get("version"), str):
                yield c


def os_packages(sbom: bytes) -> List[OsPackage]:
    out = []
    for c in _os_components(_load(sbom)):
        src, ver = _source(_props(c), c["name"], c["version"])
        out.append(OsPackage(c["name"], c["version"], c["purl"], src, ver))
    return out


def strip_epoch(version: str) -> str:
    head, sep, tail = version.partition(":")
    return tail if sep and head.isdigit() else version


class PackageIndex:
    """Motor ciktisindaki (paket adi, surum) -> envanter paketi. Epoch yazimi motorlar arasinda degisebilir."""

    def __init__(self, packages: List[OsPackage]) -> None:
        self._exact: Dict[Tuple[str, str], OsPackage] = {}
        self._loose: Dict[Tuple[str, str], OsPackage] = {}
        for p in packages:
            self._exact.setdefault((p.name, p.version), p)
            self._loose.setdefault((p.name, strip_epoch(p.version)), p)

    def find(self, name: str, version: str) -> Optional[OsPackage]:
        return self._exact.get((name, version)) or self._loose.get((name, strip_epoch(version)))


def to_grype_sbom(sbom: bytes) -> Optional[bytes]:
    """None = eslestirilecek OS paketi ya da isletim sistemi bilgisi yok (ikinci motor calistirilmaz)."""
    doc = _load(sbom)
    system = [c for c in doc.get("components") or [] if isinstance(c, dict) and c.get("type") == "operating-system"]
    components: List[Dict[str, Any]] = []
    for c in _os_components(doc):
        props = _props(c)
        purl = c["purl"]
        base, _, query = purl.partition("?")
        qualifiers = [q for q in query.split("&") if q and not q.startswith("upstream=")]
        if props.get("SrcName") and props.get("SrcVersion"):
            src, ver = _source(props, c["name"], c["version"])
            if base.startswith("pkg:deb/"):
                upstream = f"{src}@{ver}"
            elif base.startswith("pkg:rpm/"):
                upstream = f"{src}-{strip_epoch(ver)}.src.rpm"
            else:
                upstream = src
            qualifiers.append("upstream=" + urllib.parse.quote(upstream, safe=""))
        new_purl = base + ("?" + "&".join(qualifiers) if qualifiers else "")
        components.append({"bom-ref": new_purl, "type": "library", "name": c["name"], "version": c["version"], "purl": new_purl})
    if not components or not system:
        return None
    os_component = {k: system[0][k] for k in ("type", "name", "version") if k in system[0]}
    os_component["bom-ref"] = "os"
    return json.dumps(
        {"bomFormat": "CycloneDX", "specVersion": doc.get("specVersion") or "1.5", "version": 1,
         "components": [os_component, *components]}, separators=(",", ":")).encode("utf-8")
