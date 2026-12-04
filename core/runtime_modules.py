"""S5 (K5): ucuncu parti container runtime paketlerinin (docker-ce, containerd.io, runc ...) OSV `Go`
advisory'leriyle OFFLINE eslestirilmesi. Eslestirmeyi osv-scanner yapar; burada yalniz paket -> Go modulu
eslemesi ve cikti normalizasyonu vardir. SURUM KARSILASTIRMASI YOKTUR (ana surum numarasi yalniz Go modul
YOLUNU secer: `.../containerd` ve `.../containerd/v2`).

Sinirlar (docs/LIMITATIONS.md A3): dagitim disi paketin yamasi ust surum numarasina yansimayabilir; bazi
kayitlarda ust sinir yoktur (`range_unbounded` -> elle dogrulanmali); containerd.io icine gomulu runc surumu
paket meta verisinden bilinemez. Kesinlik OLCULMEDI."""

from __future__ import annotations

import json
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple

from cvss import CVSS3

from adapters.osv_scanner import NormalizedPackageMatch, NormalizedVulnerability
from adapters.trivy_image import ParsedVuln
from core.sbom_dialect import strip_epoch

ENGINE = "osv-go"
PKG_CLASS = "runtime"
PKG_TYPE = "gomod"
NOTE_UPSTREAM = "upstream_mapping"
NOTE_UNBOUNDED = "range_unbounded"

_SEMVER_RE = re.compile(r"^\d{1,6}\.\d{1,6}\.\d{1,6}(?:-[0-9A-Za-z.]{1,40})?$")
_ID_PREFIXES = ("CVE-", "GHSA-", "GO-")
_LABELS = {"LOW": "LOW", "MODERATE": "MEDIUM", "MEDIUM": "MEDIUM", "HIGH": "HIGH", "CRITICAL": "CRITICAL"}
_UNMAPPED = ("docker-ce-rootless-extras", "docker-scan-plugin")
RUNTIME_PACKAGES = (
    "docker-ce", "docker-ce-cli", "containerd.io", "docker-compose-plugin", "docker-buildx-plugin", "runc", *_UNMAPPED,
)


def upstream_version(version: str, pkg_format: str) -> Optional[str]:
    """Paket surumunden ust (upstream) surum; guvenle cikarilamiyorsa None."""
    value = strip_epoch(version)
    if pkg_format == "dpkg":
        value = value.split("-", 1)[0]  # Debian revizyonu
    value = value.replace("~", "-").split("+", 1)[0]
    return value if _SEMVER_RE.match(value) else None


def modules_for(package: str, upstream: str) -> List[str]:
    major = int(upstream.split(".", 1)[0])
    if package == "docker-ce":
        return ["github.com/docker/docker", "github.com/moby/moby"]
    if package == "docker-ce-cli":
        return ["github.com/docker/cli"]
    if package == "containerd.io":
        return [f"github.com/containerd/containerd/v{major}" if major >= 2 else "github.com/containerd/containerd"]
    if package == "docker-compose-plugin":
        return [f"github.com/docker/compose/v{major}" if major >= 2 else "github.com/docker/compose"]
    if package == "docker-buildx-plugin":
        return ["github.com/docker/buildx"]
    if package == "runc":
        return ["github.com/opencontainers/runc"]
    return []


def runtime_components(packages: Iterable[Any], pkg_format: str) -> Tuple[List[Dict[str, Any]], List[Dict[str, str]]]:
    """`packages`: UCUNCU PARTI isaretli HostPackage listesi (dagitim paketleri dagitim motorlarindadir).
    Donen: (eslestirilecek bilesenler, degerlendirilemeyenler + neden)."""
    components: List[Dict[str, Any]] = []
    unassessed: List[Dict[str, str]] = []
    for p in packages:
        if p.name not in RUNTIME_PACKAGES:
            continue
        full = f"{p.version}-{p.release}" if p.release else p.version
        upstream = upstream_version(p.version, pkg_format)
        if p.name in _UNMAPPED:
            unassessed.append({"package": p.name, "version": full[:80], "reason": "no_module_mapping"})
        elif upstream is None:
            unassessed.append({"package": p.name, "version": full[:80], "reason": "version_unmappable"})
        else:
            components.append({"package": p.name, "version": full[:200], "upstream": upstream,
                               "modules": modules_for(p.name, upstream)})
        if p.name == "containerd.io":
            unassessed.append({"package": "runc (containerd.io içinde)", "version": "", "reason": "embedded_version_unknown"})
    return components, unassessed


def build_runtime_sbom(components: List[Dict[str, Any]]) -> bytes:
    comps = []
    for c in components:
        for module in c["modules"]:
            purl = f"pkg:golang/{module}@{c['upstream']}"
            comps.append({"bom-ref": f"{c['package']}|{module}", "type": "library", "name": module,
                          "version": c["upstream"], "purl": purl})
    return json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": comps},
                      separators=(",", ":")).encode("utf-8")


def _ids(v: NormalizedVulnerability) -> List[str]:
    return [i for i in [v.canonical_id, *v.aliases] if isinstance(i, str) and i.startswith(_ID_PREFIXES)]


def _bounded(v: NormalizedVulnerability, module: str) -> bool:
    for affected in v.raw.get("affected") or []:
        if (affected.get("package") or {}).get("name") != module:
            continue
        for rng in affected.get("ranges") or []:
            if any(("fixed" in e or "last_affected" in e) for e in rng.get("events") or [] if isinstance(e, dict)):
                return True
    return False


def _score(vectors: Iterable[str]) -> Tuple[Optional[float], Optional[str]]:
    best: Tuple[Optional[float], Optional[str]] = (None, None)
    for vector in vectors:
        try:
            value = round(float(CVSS3(vector).scores()[0]), 1)
        except Exception:  # noqa: BLE001 -- bozuk vektor skorsuz sayilir
            continue
        if best[0] is None or value > best[0]:
            best = (value, vector[:200])
    return best


def _primary_id(ids: Iterable[str]) -> str:
    ordered = sorted(set(ids), key=lambda i: (next(n for n, p in enumerate(_ID_PREFIXES) if i.startswith(p)), i))
    return ordered[0]


def parse_runtime_matches(
    matches: List[NormalizedPackageMatch], components: List[Dict[str, Any]],
) -> List[ParsedVuln]:
    """Modul bazli osv-scanner ciktisi -> paket basina tekillestirilmis (CVE/GHSA/GO es anlamli) bulgular."""
    by_module: Dict[Tuple[str, str], Dict[str, Any]] = {(m, c["upstream"]): c for c in components for m in c["modules"]}
    groups: Dict[str, List[Dict[str, Any]]] = {}
    for match in matches:
        component = by_module.get((match.name, match.version.removeprefix("v")))
        if component is None:
            continue
        for v in match.vulnerabilities:
            ids = set(_ids(v)) or ({v.canonical_id[:100]} if v.canonical_id else set())
            if not ids:
                continue
            entries = groups.setdefault(component["package"], [])
            hits = [g for g in entries if g["ids"] & ids]
            group = {"ids": ids, "records": [(v, match.name)], "component": component}
            for hit in hits:
                group["ids"] |= hit["ids"]
                group["records"] += hit["records"]
                entries.remove(hit)
            entries.append(group)
    out: List[ParsedVuln] = []
    for package in sorted(groups):
        for group in groups[package]:
            component, records = group["component"], group["records"]
            known = [i for i in group["ids"] if i.startswith(_ID_PREFIXES)]
            vuln_id = _primary_id(known) if known else sorted(group["ids"])[0]
            fixed = sorted({f.removesuffix("+incompatible")[:40] for v, _ in records for f in v.fixed_versions})
            bounded = any(_bounded(v, module) for v, module in records)
            score, vector = _score(v.severity_cvss_vector for v, _ in records if v.severity_cvss_vector)
            label = next((_LABELS[str(v.database_specific_severity).upper()] for v, _ in records
                          if str(v.database_specific_severity).upper() in _LABELS), None)
            out.append(ParsedVuln(
                pkg_class=PKG_CLASS, pkg_type=PKG_TYPE, package_name=package, version=component["version"], purl=None,
                pkg_key=f"src:{PKG_TYPE}:{package}", vuln_id=vuln_id[:100],
                aliases=sorted(i[:100] for i in group["ids"] if i != vuln_id)[:20], severity_label=label, cvss_score=score,
                cvss_vector=vector, cvss_source="osv" if score is not None else None, data_source=ENGINE,
                vendor_status="fixed" if fixed else None, fixed_version=", ".join(fixed)[:200] or None, engines=(ENGINE,),
                source_package=package, binaries=((package, component["version"]),),
                note=NOTE_UPSTREAM if bounded else NOTE_UNBOUNDED,
            ))
    return out
