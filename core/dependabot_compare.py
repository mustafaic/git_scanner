"""Dependabot karsilastirmasi (master_prompt.md 8): "tools/dependabot_compare.py
... Dependabot alert'lerini aracimizin bulgularıyla karşılaştırıp kaçırdığımız
bulguları (recall) ve çelişkileri raporlar; Dependabot burada yalnızca
bağımsız doğrulama kaynağıdır, ürün akışına girmez."

Bu modul SAF FONKSIYONLARDAN olusur (core/finding_model.py ile ayni desen):
HTTP/DB baglantisi yok, sadece ilkel veri alir -- tools/dependabot_compare.py
I/O'yu (GitHub API, Postgres) yapip bu fonksiyonlara besler.

EKOSISTEM ESLEMESI (2026-11-09, resmi dokumandan dogrulandi -- bkz.
docs/VERIFIED_FACTS.md): Dependabot'un `ecosystem` degerleri OSV/bizim
ECOSYSTEM_* sabitlerimizden FARKLI string'ler kullanir. KRITIK: Rust icin
Dependabot "rust" der, "cargo" DEMEZ (ilk tahminin tersi, resmi dokumandan
duzeltildi)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set

from core.lockfile_parser import (
    ECOSYSTEM_CARGO,
    ECOSYSTEM_GO,
    ECOSYSTEM_MAVEN,
    ECOSYSTEM_NPM,
    ECOSYSTEM_NUGET,
    ECOSYSTEM_PACKAGIST,
    ECOSYSTEM_PYPI,
    ECOSYSTEM_RUBYGEMS,
)

# Dependabot ecosystem string -> bizim ECOSYSTEM_* sabitimiz. "pub" (Dart/
# Flutter) icin karsiligimiz yok (core/lockfile_parser.py desteklemiyor).
DEPENDABOT_ECOSYSTEM_MAP: Dict[str, str] = {
    "npm": ECOSYSTEM_NPM,
    "pip": ECOSYSTEM_PYPI,
    "go": ECOSYSTEM_GO,
    "rust": ECOSYSTEM_CARGO,
    "composer": ECOSYSTEM_PACKAGIST,
    "maven": ECOSYSTEM_MAVEN,
    "nuget": ECOSYSTEM_NUGET,
    "rubygems": ECOSYSTEM_RUBYGEMS,
}


def map_dependabot_ecosystem(ecosystem: str) -> Optional[str]:
    """None donerse bu ekosistem bizim tarafimizda desteklenmiyor --
    karsilastirma YAPILAMAZ (yanlis-pozitif 'kacirdik' raporu URETILMEMELI)."""
    return DEPENDABOT_ECOSYSTEM_MAP.get(ecosystem)


def alert_vulnerability_ids(alert: Dict[str, Any]) -> Set[str]:
    """Bir Dependabot alert'inin GHSA/CVE kimliklerini (karsilastirma icin
    kullanilacak TUM ad varyantlarini) doner."""
    advisory = alert.get("security_advisory") or {}
    ids: Set[str] = set()
    if advisory.get("ghsa_id"):
        ids.add(advisory["ghsa_id"])
    if advisory.get("cve_id"):
        ids.add(advisory["cve_id"])
    for identifier in advisory.get("identifiers") or []:
        value = identifier.get("value")
        if value:
            ids.add(value)
    return ids


def finding_vulnerability_ids(canonical_vulnerability_id: str, aliases: List[str]) -> Set[str]:
    return {canonical_vulnerability_id, *aliases}


@dataclass
class FindingLite:
    """Karsilastirma icin Finding modelinin minimal izdusumu -- core/
    bu dosya ORM'e bagli olmasin diye (test edilebilirlik, kural: finding_model.py
    ile ayni felsefe)."""

    package_name: str
    ecosystem: str
    canonical_vulnerability_id: str
    aliases: List[str] = field(default_factory=list)
    # V3-1: 'lockfile' (dogrulanmis/VERIFIED yol) | 'manifest' (lockfile'siz aralik kesisimi,
    # Needs Review). Dependabot alert'i yalniz manifest bulgusuyla eslesirse AYRI sayilir.
    origin: str = "lockfile"


@dataclass
class AlertComparisonResult:
    repo_full_name: str
    matched_alert_numbers: List[int] = field(default_factory=list)
    matched_only_via_manifest_alert_numbers: List[int] = field(default_factory=list)  # V3-1: POSSIBLY_AFFECTED ile yakalanan
    missed_alert_numbers: List[int] = field(default_factory=list)  # RECALL GAP -- kritik metrik
    unsupported_ecosystem_alert_numbers: List[int] = field(default_factory=list)
    extra_findings_without_alert: List[str] = field(default_factory=list)  # bilgi amacli, FP ANLAMINA GELMEZ


def compare_alerts_to_findings(
    repo_full_name: str, alerts: List[Dict[str, Any]], findings: List[FindingLite],
) -> AlertComparisonResult:
    """`alerts` SADECE `state == "open"` olanlari icermeli (cagiran taraf
    filtreler, bkz. tools/dependabot_compare.py). Eslesme kurali: AYNI
    ekosistem + (GHSA/CVE kimlik kesisimi bos degil). Paket adi/surum
    KARSILASTIRMADA KULLANILMAZ -- Dependabot "fixed" oldugunu dusundugu
    bir surumle bizden farkli bir an'da ayni zafiyeti raporlayabilir,
    asil onemli olan "bu zafiyeti biliyor muyuz" sorusu (recall)."""
    result = AlertComparisonResult(repo_full_name=repo_full_name)

    finding_id_sets = [finding_vulnerability_ids(f.canonical_vulnerability_id, f.aliases) for f in findings]
    finding_ecosystems = [f.ecosystem for f in findings]
    matched_finding_indices: Set[int] = set()

    for alert in alerts:
        number = alert.get("number")
        dependabot_ecosystem = ((alert.get("dependency") or {}).get("package") or {}).get("ecosystem", "")
        our_ecosystem = map_dependabot_ecosystem(dependabot_ecosystem)
        if our_ecosystem is None:
            result.unsupported_ecosystem_alert_numbers.append(number)
            continue

        alert_ids = alert_vulnerability_ids(alert)
        found = False
        found_lockfile = False
        for i, (ids, eco) in enumerate(zip(finding_id_sets, finding_ecosystems)):
            if eco == our_ecosystem and ids & alert_ids:
                found = True
                found_lockfile = found_lockfile or findings[i].origin == "lockfile"
                matched_finding_indices.add(i)
        if found:
            result.matched_alert_numbers.append(number)
            if not found_lockfile:
                result.matched_only_via_manifest_alert_numbers.append(number)
        else:
            result.missed_alert_numbers.append(number)

    for i, f in enumerate(findings):
        if i not in matched_finding_indices:
            result.extra_findings_without_alert.append(f.canonical_vulnerability_id)

    return result


# --- V3-1: kacirilan alert'lerin ACIKLANMASI ----------------------------------

import re as _re  # noqa: E402

from orchestrator.blind_spots import (  # noqa: E402
    _UNRECOGNIZED_PATTERNS, _VENDOR_DIR_RE, UNRECOGNIZED_MANIFEST_BASENAMES,
)

EXPLAIN_UNRECOGNIZED_MANIFEST = "BILINEN_KOR_NOKTA:tanimayan_manifest"
EXPLAIN_VENDORED = "BILINEN_KOR_NOKTA:vendored"
EXPLAIN_PNPM_DEV_ONLY = "OLASI_NEDEN:pnpm_yalniz_dev_bagimlilik_envanterde_yok"
EXPLAIN_UNPINNED = "BILINEN_KOR_NOKTA:requirements_surum_sabit_degil"
EXPLAIN_GIT_URL = "BILINEN_KOR_NOKTA:git_url_bagimlilik"
EXPLAIN_UNMATCHED = "OLASI_NEDEN:eslesmeyen_zafiyetli_paket(ad/surum uyusmazligi)"
EXPLAIN_UNEXPLAINED = "ACIKLANAMADI(gercek recall acigi adayi)"


def classify_missed_alert(alert: Dict[str, Any], blind_spots: Dict[str, Any], unmatched_samples: List[str]) -> str:
    """KACIRILAN bir alert'in bilinen bir kor noktaya/hataya denk gelip gelmedigi.
    `blind_spots`: repo'nun son extraction `details.blind_spots`. ACIKLANAMAYAN
    kalemler asil recall acigi adaylaridir -- elle incelenmeli."""
    dep = alert.get("dependency") or {}
    manifest_path = dep.get("manifest_path") or ""
    base = manifest_path.rsplit("/", 1)[-1]
    name = ((dep.get("package") or {}).get("name") or "").lower()
    if _VENDOR_DIR_RE.search(manifest_path):
        return EXPLAIN_VENDORED
    if base in UNRECOGNIZED_MANIFEST_BASENAMES or any(p.match(base) for p in _UNRECOGNIZED_PATTERNS):
        return EXPLAIN_UNRECOGNIZED_MANIFEST
    if base == "requirements.txt" and (blind_spots.get("unpinned_requirement") or {}).get("count"):
        return EXPLAIN_UNPINNED
    if any(name and name in s.lower() for s in ((blind_spots.get("git_url_dependency") or {}).get("samples") or [])):
        return EXPLAIN_GIT_URL
    if base == "pnpm-lock.yaml":
        return EXPLAIN_PNPM_DEV_ONLY
    if any(name and name in s.lower() for s in unmatched_samples):
        return EXPLAIN_UNMATCHED
    return EXPLAIN_UNEXPLAINED


def missed_alert_id_prefixes(alerts: List[Dict[str, Any]], missed_numbers: List[int]) -> Dict[str, int]:
    """Kacirilanlarin kimlik oneki dagilimi (CVE'siz/GHSA-only advisory'lerin
    kacip kacmadigini gormek icin; V3 'CVE- onekine gore filtreleme YOK' kontrolu)."""
    wanted = set(missed_numbers)
    counts: Dict[str, int] = {}
    for a in alerts:
        if a.get("number") in wanted:
            ids = alert_vulnerability_ids(a)
            kinds = {i.split("-")[0] for i in ids} or {"?"}
            for k in kinds:
                counts[k] = counts.get(k, 0) + 1
    return counts
