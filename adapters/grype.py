"""K4: Grype 0.122.1 -- OS paketleri icin IKINCI eslestirme motoru (birlesim; Trivy ana motordur).

Calistirma yalniz worker'da (agsiz). Cevrimici davranislarin TAMAMI ortam degiskeniyle kapatilir
(docs/VERIFIED_FACTS.md A0-1, A3): DB/uygulama guncelleme kontrolu ve harici kaynaklar kapali; DB tazeligi
orchestrator'in kapisindadir. ESM/EUS "fix channel" kapalidir: abonelik gerektiren duzeltme "yama mevcut"
gorunmez (S4). NVD CPE eslesmeleri (`cpe-match`) ALINMAZ: dagitim danismani degil, ust surum aralik
karsilastirmasidir ve backport'u yok sayar.

Cikti GUVENILMEYEN veridir: beyaz listeli alanlar, uzunluk ve adet limiti."""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from adapters.trivy_image import MAX_FINDINGS_PER_IMAGE, ParsedVuln, TrivyRunResult

ENGINE = "grype"
OS_TYPES = ("deb", "rpm", "apk")
_SEVERITY = {"negligible": "LOW", "low": "LOW", "medium": "MEDIUM", "high": "HIGH", "critical": "CRITICAL", "unknown": "UNKNOWN"}
_FIX_STATE = {"fixed": "fixed", "not-fixed": "affected", "wont-fix": "will_not_fix"}


def grype_env(db_dir: str) -> Dict[str, str]:
    return {
        "PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": "/tmp", "TMPDIR": "/tmp", "XDG_CACHE_HOME": "/tmp",
        "GRYPE_DB_CACHE_DIR": db_dir,
        "GRYPE_DB_AUTO_UPDATE": "false",
        "GRYPE_CHECK_FOR_APP_UPDATE": "false",
        "GRYPE_DB_VALIDATE_AGE": "false",
        "GRYPE_DB_VALIDATE_BY_HASH_ON_START": "false",
        "GRYPE_EXTERNAL_SOURCES_ENABLE": "false",
        "GRYPE_FIX_CHANNEL_UBUNTU_ESM_APPLY": "never",
        "GRYPE_FIX_CHANNEL_REDHAT_EUS_APPLY": "never",
    }


def run_sbom_match(binary_path: str, sbom_path: str, db_dir: str, timeout_seconds: int = 300) -> TrivyRunResult:
    try:
        proc = subprocess.run(
            [binary_path, f"sbom:{sbom_path}", "-o", "json", "-q"], capture_output=True, timeout=timeout_seconds,
            env=grype_env(db_dir),
        )
    except subprocess.TimeoutExpired as exc:
        return TrivyRunResult(exit_code=-1, stdout=b"", stderr=str(exc).encode("utf-8"))
    return TrivyRunResult(exit_code=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)


@dataclass
class GrypeReport:
    distro: str  # '' = isletim sistemi taninmadi (0 eslesme "temiz" DEGILDIR)
    distro_version: str
    vulns: List[ParsedVuln] = field(default_factory=list)
    skipped_cpe: int = 0


def _s(value: Any, limit: int) -> Optional[str]:
    return value[:limit] if isinstance(value, str) and value else None


def _dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> List[Any]:
    return value if isinstance(value, list) else []


def _cvss(vuln: Dict[str, Any], related: List[Any]) -> tuple:
    """V3 taban skoru: once dagitim kaydi, sonra iliskili NVD kaydi."""
    for source, entry in [(vuln, vuln)] + [(r, r) for r in related if isinstance(r, dict)]:
        for c in _list(entry.get("cvss")):
            c = _dict(c)
            score = _dict(c.get("metrics")).get("baseScore")
            if str(c.get("version", "")).startswith("3") and isinstance(score, (int, float)) \
                    and not isinstance(score, bool) and 0 <= score <= 10:
                namespace = str(source.get("namespace") or "grype").split(":", 1)[0]
                return round(float(score), 1), _s(c.get("vector"), 200), namespace[:30]
    return None, None, None


def _aliases(vuln_id: str, vuln: Dict[str, Any], related: List[Any]) -> List[str]:
    out = [a for a in (_s(_dict(x).get("id"), 100) for x in _list(vuln.get("advisories"))) if a]
    others = sorted({r for r in (_s(_dict(x).get("id"), 100) for x in related) if r and r != vuln_id})
    if len(others) == 1:  # birden cok iliskili kimlik = farkli zafiyetler olabilir; es anlamli sayilmaz
        out.append(others[0])
    return list(dict.fromkeys(a for a in out if a != vuln_id))[:20]


def parse_report(raw: bytes) -> GrypeReport:
    try:
        doc = json.loads(raw.decode("utf-8")) if raw.strip() else None
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"grype_report_unparseable: {exc}"[:200]) from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("matches"), list) or not isinstance(doc.get("descriptor"), dict):
        raise ValueError("grype_report_unexpected_shape")
    distro = _dict(doc.get("distro"))
    report = GrypeReport(_s(distro.get("name"), 50) or "", _s(distro.get("version"), 50) or "")
    seen = set()
    for match in doc["matches"]:
        match = _dict(match)
        artifact, vuln = _dict(match.get("artifact")), _dict(match.get("vulnerability"))
        kind = artifact.get("type")
        if kind not in OS_TYPES:
            continue
        details = _list(match.get("matchDetails"))
        if details and all(_dict(d).get("type") == "cpe-match" for d in details):
            report.skipped_cpe += 1
            continue
        vuln_id, name = _s(vuln.get("id"), 100), _s(artifact.get("name"), 300)
        version = _s(artifact.get("version"), 200)
        if not (vuln_id and name and version):
            continue
        key = (name, version, vuln_id)
        if key in seen:
            continue
        seen.add(key)
        related = _list(match.get("relatedVulnerabilities"))
        fix = _dict(vuln.get("fix"))
        status = _FIX_STATE.get(fix.get("state"))
        fixed = None
        if status == "fixed":
            versions = [v for v in _list(fix.get("versions")) if isinstance(v, str) and v]
            fixed = versions[0].removeprefix("0:")[:200] if versions else None
        score, vector, source = _cvss(vuln, related)
        severity = _SEVERITY.get(str(vuln.get("severity", "")).lower())
        purl = _s(artifact.get("purl"), 500)
        report.vulns.append(ParsedVuln(
            pkg_class="os-pkgs", pkg_type=report.distro or str(kind), package_name=name, version=version, purl=purl,
            pkg_key=purl or f"os-pkgs:{kind}:{name}", vuln_id=vuln_id, aliases=_aliases(vuln_id, vuln, related),
            severity_label=severity, cvss_score=score, cvss_vector=vector, cvss_source=source,
            data_source=_s(str(vuln.get("namespace") or "").split(":", 1)[0], 50), vendor_status=status, fixed_version=fixed,
            engines=(ENGINE,),
        ))
        if len(report.vulns) >= MAX_FINDINGS_PER_IMAGE:
            break
    return report
