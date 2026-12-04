"""Trivy ile IMAJ taramasi (V3-2, D4/D5). Iki asamali, SABIT komut kaliplari:

  1. `trivy image --input <OCI layout> --format cyclonedx --scanners ""`
       -> imajin paket ENVANTERI (CycloneDX). Zafiyet DB'si GEREKMEZ, secret /
          misconfig tarayicisi CALISMAZ (bos tarayici listesi), imaj yapilandirmasi
          (Env/Cmd) taranmaz (`--image-config-scanners` HIC verilmez).
  2. `trivy sbom <envanter> --scanners vuln --format json`
       -> offline DB ile eslestirme. Imaji YENIDEN CEKMEDEN gunluk eslestirme
          bu adimdir (V3-0 spike: dogrudan imaj taramasiyla 67/67 birebir).

JAR/WAR/EAR/PAR dosyalari `--skip-files` ile atlanir: Java kutuphaneleri DEGERLENDIRILMEZ (arayuzde yazar).

Dogrulanan bayraklar (docs/VERIFIED_FACTS.md V3-0/V3-2): `--skip-db-update
--skip-java-db-update --skip-check-update --skip-vex-repo-update --offline-scan
--disable-telemetry --skip-version-check --no-progress`; `trivy sbom`
`--skip-check-update` KABUL ETMEZ; salt-okunur DB icin `--cache-backend memory`.

Trivy ciktisi ve SBOM icerigi GUVENILMEYEN veridir (paket adlari/supplier/lisans
imajdan gelir): ayristirma beyaz listeli alanlarla ve uzunluk limitleriyle yapilir;
`ImageConfig` (Env, secret icerebilir) HICBIR ZAMAN okunmaz/saklanmaz.
"""

from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

_COMMON_OFFLINE = [
    "--skip-db-update", "--skip-java-db-update", "--skip-vex-repo-update", "--offline-scan",
    "--disable-telemetry", "--skip-version-check", "--no-progress",
]
# Java arsivleri KAPSAM DISI (Java DB indirilmez). Atlanmazlarsa tek bir .jar bile Trivy'nin TUM imaj
# envanterini dusurur ("--skip-java-db-update cannot be specified on the first run"). Uzanti eslesmesi Trivy'de
# buyuk/kucuk harf duyarsiz, glob duyarli: her harf iki bicimde yazilir.
JAVA_ARCHIVE_SKIP = "**/*.[jJ][aA][rR],**/*.[wW][aA][rR],**/*.[eE][aA][rR],**/*.[pP][aA][rR]"
IMAGE_SBOM_FLAGS = [
    "--format", "cyclonedx", "--scanners", "", "--skip-check-update", "--skip-files", JAVA_ARCHIVE_SKIP, *_COMMON_OFFLINE,
]
# `trivy sbom` --skip-check-update'i tanimaz (V3-0 spike).
SBOM_MATCH_FLAGS = ["--format", "json", "--scanners", "vuln", *_COMMON_OFFLINE]

MAX_FINDINGS_PER_IMAGE = 50_000
MAX_SBOM_BYTES = 40 * 1024 * 1024
MAX_STR = 300


@dataclass
class TrivyRunResult:
    exit_code: int
    stdout: bytes
    stderr: bytes


def _run(args: List[str], timeout_seconds: int, env_extra: Optional[Dict[str, str]] = None) -> TrivyRunResult:
    env = dict(os.environ)
    env.update(env_extra or {})
    try:
        proc = subprocess.run(args, capture_output=True, timeout=timeout_seconds, env=env)
    except subprocess.TimeoutExpired as exc:
        return TrivyRunResult(exit_code=-1, stdout=b"", stderr=str(exc).encode("utf-8"))
    return TrivyRunResult(exit_code=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)


def run_image_sbom(binary_path: str, layout_dir: str, work_dir: str, timeout_seconds: int = 900) -> TrivyRunResult:
    """OCI layout dizininden CycloneDX envanteri. `work_dir`: gecici onbellek (tmpfs)."""
    return _run(
        [binary_path, "image", "--input", layout_dir, *IMAGE_SBOM_FLAGS, "--cache-dir", work_dir,
         "--cache-backend", "memory", "--quiet"],
        timeout_seconds, {"TRIVY_CACHE_DIR": work_dir},
    )


def run_sbom_match(binary_path: str, sbom_path: str, db_dir: str, timeout_seconds: int = 300) -> TrivyRunResult:
    """Saklanmis CycloneDX envanterini offline DB ile eslestirir. `db_dir`: icinde
    `db/trivy.db` olan (salt-okunur) dizin."""
    return _run(
        [binary_path, "sbom", sbom_path, *SBOM_MATCH_FLAGS, "--cache-dir", db_dir, "--cache-backend", "memory", "--quiet"],
        timeout_seconds, {"TRIVY_CACHE_DIR": db_dir},
    )


# --- CycloneDX envanteri: temizleme + ozet --------------------------------------

_DROP_COMPONENT_KEYS = {"supplier", "licenses", "hashes", "externalReferences", "evidence", "author", "publisher", "description", "manufacturer"}
_MAX_PROP_VALUE = 500


def sanitize_cyclonedx(raw: bytes) -> bytes:
    """Saklamadan once: guvenilmeyen serbest metin alanlarini (supplier, lisans, hash,
    aciklama...) ve devasa deger/ozellikleri at. Eslestirme icin gereken alanlar
    (purl, name, version, tur, `aquasecurity:trivy:*` ozellikleri) KORUNUR -- bunu
    gercek Trivy ile dogrulayan test: tests/unit/test_v3_image_pipeline.py."""
    if len(raw) > MAX_SBOM_BYTES:
        raise ValueError("sbom_too_large")
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"sbom_unparseable: {exc}") from exc
    if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX":
        raise ValueError("sbom_not_cyclonedx")
    clean = {k: doc[k] for k in ("bomFormat", "specVersion", "serialNumber", "version") if k in doc}
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    clean["metadata"] = {"component": _clean_component(meta.get("component"))} if isinstance(meta.get("component"), dict) else {}
    comps: List[Dict[str, Any]] = []
    for c in doc.get("components") or []:
        if isinstance(c, dict):
            comps.append(_clean_component(c))
    clean["components"] = comps
    deps = doc.get("dependencies")
    if isinstance(deps, list):
        clean["dependencies"] = [d for d in deps if isinstance(d, dict)][:200_000]
    return json.dumps(clean, separators=(",", ":")).encode("utf-8")


def _clean_component(comp: Dict[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key, value in comp.items():
        if key in _DROP_COMPONENT_KEYS:
            continue
        if key == "properties" and isinstance(value, list):
            props = []
            for p in value:
                if isinstance(p, dict) and isinstance(p.get("name"), str) and isinstance(p.get("value"), str):
                    props.append({"name": p["name"][:100], "value": p["value"][:_MAX_PROP_VALUE]})
            out[key] = props
        elif isinstance(value, str):
            out[key] = value[:_MAX_PROP_VALUE]
        elif key in ("components",) and isinstance(value, list):
            out[key] = [_clean_component(c) for c in value if isinstance(c, dict)]
        else:
            out[key] = value
    return out


def count_sbom_components(sbom: bytes) -> int:
    try:
        doc = json.loads(sbom.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return 0
    return sum(1 for c in doc.get("components") or [] if isinstance(c, dict) and c.get("type") == "library")


# --- Zafiyet raporu ayristirma ---------------------------------------------------


@dataclass
class ParsedVuln:
    pkg_class: str  # 'os-pkgs' | 'lang-pkgs'
    pkg_type: str
    package_name: str
    version: str
    purl: Optional[str]
    pkg_key: str
    vuln_id: str
    aliases: List[str]
    severity_label: Optional[str]
    cvss_score: Optional[float]
    cvss_vector: Optional[str]
    cvss_source: Optional[str]
    data_source: Optional[str]
    vendor_status: Optional[str]
    fixed_version: Optional[str]
    # A3 (K4/K5/S6): bulguyu bildiren motorlar; ikinci motorun gorusu (celiski kaydi); sunucu bulgularinda
    # kaynak paket ve etkilenen ikili paketler; eslemeye iliskin not.
    engines: Tuple[str, ...] = ("trivy",)
    other_engine: Optional[str] = None
    other_status: Optional[str] = None
    other_fixed: Optional[str] = None
    source_package: Optional[str] = None
    binaries: Tuple[Tuple[str, str], ...] = ()
    note: Optional[str] = None


@dataclass
class ParsedImageReport:
    os_family: Optional[str]
    os_name: Optional[str]
    eosl: Optional[bool]
    result_count: int
    vulns: List[ParsedVuln] = field(default_factory=list)


_SEVERITIES = {"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
_CVSS_PRIORITY = ["nvd", "ghsa", "redhat"]


def _s(value: Any, limit: int = MAX_STR) -> Optional[str]:
    if isinstance(value, str) and value:
        return value[:limit]
    return None


def _pick_cvss(cvss: Any) -> tuple:
    """Birden cok kaynaktan (nvd, ghsa, redhat, ...) V3 skoru sec: oncelik sirasi sabit,
    sonra alfabetik (deterministik). Donen: (skor, vektor, kaynak)."""
    if not isinstance(cvss, dict):
        return None, None, None
    order = [s for s in _CVSS_PRIORITY if s in cvss] + sorted(s for s in cvss if s not in _CVSS_PRIORITY)
    for source in order:
        entry = cvss[source]
        if not isinstance(entry, dict):
            continue
        score, vector = entry.get("V3Score"), entry.get("V3Vector")
        if isinstance(score, (int, float)) and not isinstance(score, bool) and 0 <= score <= 10:
            return round(float(score), 1), _s(vector, 200), source[:30]
    return None, None, None


def parse_vulnerability_report(raw: bytes) -> ParsedImageReport:
    """`trivy sbom --format json` ciktisi -> beyaz listeli alanlar. `ImageConfig`,
    `Layers`, `Description`, `References`... HIC okunmaz. Bozuk girdi ValueError."""
    try:
        doc = json.loads(raw.decode("utf-8")) if raw.strip() else None
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"report_unparseable: {exc}") from exc
    if not isinstance(doc, dict) or "Results" not in doc and "Metadata" not in doc:
        raise ValueError("report_unexpected_shape")
    meta = doc.get("Metadata") if isinstance(doc.get("Metadata"), dict) else {}
    os_meta = meta.get("OS") if isinstance(meta.get("OS"), dict) else {}
    eosl = os_meta.get("EOSL")
    report = ParsedImageReport(
        os_family=_s(os_meta.get("Family"), 50), os_name=_s(os_meta.get("Name"), 100),
        eosl=eosl if isinstance(eosl, bool) else None, result_count=0,
    )
    results = doc.get("Results")
    if results is None:
        return report
    if not isinstance(results, list):
        raise ValueError("report_results_not_list")
    seen = set()
    for result in results:
        if not isinstance(result, dict):
            continue
        report.result_count += 1
        pkg_class = result.get("Class") if result.get("Class") in ("os-pkgs", "lang-pkgs") else None
        if pkg_class is None:
            continue
        pkg_type = _s(result.get("Type"), 30) or "unknown"
        for vuln in result.get("Vulnerabilities") or []:
            if not isinstance(vuln, dict):
                continue
            vuln_id, name, version = _s(vuln.get("VulnerabilityID"), 100), _s(vuln.get("PkgName")), _s(vuln.get("InstalledVersion"), 200)
            if not vuln_id or not name or not version:
                continue
            status = _s(vuln.get("Status"), 30)
            if status == "not_affected":
                continue
            ident = vuln.get("PkgIdentifier") if isinstance(vuln.get("PkgIdentifier"), dict) else {}
            purl = _s(ident.get("PURL"), 500)
            pkg_key = purl or f"{pkg_class}:{pkg_type}:{name}"
            key = (pkg_key, version, vuln_id)
            if key in seen:
                continue
            seen.add(key)
            severity = vuln.get("Severity")
            score, vector, source = _pick_cvss(vuln.get("CVSS"))
            data_source = vuln.get("DataSource") if isinstance(vuln.get("DataSource"), dict) else {}
            aliases = [a[:100] for a in (vuln.get("VendorIDs") or []) if isinstance(a, str) and a][:20]
            report.vulns.append(
                ParsedVuln(
                    pkg_class=pkg_class, pkg_type=pkg_type, package_name=name, version=version, purl=purl, pkg_key=pkg_key[:500],
                    vuln_id=vuln_id, aliases=aliases, severity_label=severity if severity in _SEVERITIES else None,
                    cvss_score=score, cvss_vector=vector, cvss_source=source,
                    data_source=_s(data_source.get("ID"), 50), vendor_status=status, fixed_version=_s(vuln.get("FixedVersion"), 200),
                )
            )
            if len(report.vulns) >= MAX_FINDINGS_PER_IMAGE:
                return report
    return report
