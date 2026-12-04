"""K4 + S6: motor sonuclarinin birlesimi ve sunucu bulgularinin kaynak paket bazinda gruplanmasi. SAF fonksiyonlar.

Birlestirme kurali: ayni paket (ad + epoch'suz surum) icin bir kaydin KIMLIGI digerinin kimlik kumesinde ise
ayni zafiyettir. Vendor danisma PAKETLERI (RHSA, DSA, USN ...) kimlik kumesine ALINMAZ: tek danisma birden cok
CVE'yi kapsar, esitlik sayilsaydi farkli zafiyetler tek bulguya cokerdi. Hicbir bulgu atilmaz (danisman
onekine gore FILTRE yoktur); yalniz hatali birlestirme engellenir. Surum karsilastirmasi yapilmaz."""

from __future__ import annotations

from dataclasses import replace
from typing import Dict, Iterable, List, Optional, Set, Tuple

from adapters.trivy_image import ParsedVuln
from core.sbom_dialect import PackageIndex, strip_epoch

BUNDLE_PREFIXES = ("RHSA-", "RHBA-", "RHEA-", "DSA-", "DLA-", "USN-", "ELSA-", "RLSA-", "ALSA-", "ALAS", "SUSE-", "openSUSE-")
_FIX_RANK = {"fixed": 0, "affected": 1, "fix_deferred": 1, "under_investigation": 1, "end_of_life": 1, "will_not_fix": 2}


def identity_ids(vuln_id: str, aliases: Iterable[str]) -> Set[str]:
    return {vuln_id} | {a for a in (aliases or []) if not a.startswith(BUNDLE_PREFIXES)}


def same_vulnerability(a_id: str, a_aliases: Iterable[str], b_id: str, b_aliases: Iterable[str]) -> bool:
    return a_id in identity_ids(b_id, b_aliases) or b_id in identity_ids(a_id, a_aliases)


def _union(*lists: Iterable[str]) -> List[str]:
    return list(dict.fromkeys(x for items in lists for x in (items or [])))[:20]


def _package_identity(v: ParsedVuln) -> Tuple[str, str]:
    return v.package_name, strip_epoch(v.version)


def merge_engines(primary: List[ParsedVuln], secondary: List[ParsedVuln], index: PackageIndex) -> List[ParsedVuln]:
    """`primary` degerleri korunur; ikinci motorun durumu `other_*` alanlarinda tasinir (celiski kaydi icin)."""
    merged = list(primary)
    by_package: Dict[Tuple[str, str], List[int]] = {}
    for i, v in enumerate(merged):
        if v.pkg_class == "os-pkgs":
            by_package.setdefault(_package_identity(v), []).append(i)
    for s in secondary:
        slots = by_package.get(_package_identity(s), [])
        match = next((i for i in slots if same_vulnerability(
            merged[i].vuln_id, merged[i].aliases, s.vuln_id, s.aliases)), None)
        if match is not None:
            p = merged[match]
            extra = [x for x in [s.vuln_id, *s.aliases] if x != p.vuln_id]
            changes = {"aliases": _union(p.aliases, extra)}
            if s.engines[0] not in p.engines:
                changes.update(engines=p.engines + s.engines, other_engine=s.engines[0], other_status=s.vendor_status,
                               other_fixed=s.fixed_version)
            if p.cvss_score is None and s.cvss_score is not None:
                changes.update(cvss_score=s.cvss_score, cvss_vector=s.cvss_vector, cvss_source=s.cvss_source)
            if p.severity_label in (None, "UNKNOWN") and s.severity_label:
                changes["severity_label"] = s.severity_label
            merged[match] = replace(p, **changes)
            continue
        # Yalniz ikinci motor: paket kimligi (purl, tur, surum yazimi) birincil motorunkine hizalanir.
        peer = merged[slots[0]] if slots else None
        package = index.find(s.package_name, s.version)
        if peer is not None:
            s = replace(s, pkg_key=peer.pkg_key, purl=peer.purl, pkg_type=peer.pkg_type, version=peer.version)
        elif package is not None:
            s = replace(s, pkg_key=package.purl[:500], purl=package.purl[:500], version=package.version)
        by_package.setdefault(_package_identity(s), []).append(len(merged))
        merged.append(s)
    return merged


# Ubuntu 25.10+ coreutils gecis paketleri: ikili adi `coreutils`, kaynagi `coreutils-from` ve surumu 0.0.0~...;
# asil GNU surumu `gnu-coreutils`'tedir. Grype ikili adini coreutils advisory'siyle eslestirip duzeltilmis
# sistemde de "yamasi var" diyebilir (lab, LIMITATIONS 94). Bulgu GIZLENMEZ; arayuzde isaretlenir.
TRANSITION_SOURCES = frozenset({"coreutils-from"})
NOTE_TRANSITION_PACKAGE = "transition_package"


def group_by_source(vulns: List[ParsedVuln], index: PackageIndex) -> List[ParsedVuln]:
    """S6: sunucu bulgu anahtari (zafiyet, KAYNAK paket). Ayni kaynaktan uretilen ikili paketler tek bulgudur."""
    groups: Dict[str, List[List[ParsedVuln]]] = {}
    versions: Dict[str, str] = {}
    for v in vulns:
        package = index.find(v.package_name, v.version)
        source = package.source_name if package else v.package_name
        versions.setdefault(source, package.source_version if package else v.version)
        buckets = groups.setdefault(source, [])
        bucket = next((b for b in buckets if any(
            same_vulnerability(x.vuln_id, x.aliases, v.vuln_id, v.aliases) for x in b)), None)
        if bucket is None:
            buckets.append([v])
        else:
            bucket.append(v)
    out: List[ParsedVuln] = []
    for source in sorted(groups):
        for bucket in groups[source]:
            ordered = sorted(bucket, key=lambda x: (
                0 if "trivy" in x.engines else 1, _FIX_RANK.get(x.vendor_status, 3), x.package_name, x.version, x.vuln_id))
            lead = ordered[0]
            engines = tuple(dict.fromkeys(e for x in ordered for e in x.engines))
            other = _other_view(lead, ordered, engines)
            scored = max((x for x in ordered if x.cvss_score is not None), key=lambda x: x.cvss_score, default=lead)
            ids = _union(*([x.vuln_id, *x.aliases] for x in ordered))
            note = lead.note
            if source in TRANSITION_SOURCES:
                note = NOTE_TRANSITION_PACKAGE
            out.append(replace(
                lead, note=note, pkg_key=f"src:{lead.pkg_type}:{source}"[:500], package_name=source[:300], version=versions[source][:200],
                purl=None, source_package=source[:300], engines=engines,
                binaries=tuple(sorted({(x.package_name, x.version) for x in ordered})),
                aliases=[a for a in ids if a != lead.vuln_id], cvss_score=scored.cvss_score, cvss_vector=scored.cvss_vector,
                cvss_source=scored.cvss_source, severity_label=lead.severity_label or scored.severity_label, **other,
            ))
    return out


def _other_view(lead: ParsedVuln, bucket: List[ParsedVuln], engines: Tuple[str, ...]) -> dict:
    if len(engines) < 2:
        return {"other_engine": None, "other_status": None, "other_fixed": None}
    # Ayni ikili pakette iki motorun gorusu varsa o; yoksa yalniz-ikinci-motor kaydi.
    paired: Optional[ParsedVuln] = lead if lead.other_engine else next((x for x in bucket if x.other_engine), None)
    if paired is not None:
        return {"other_engine": paired.other_engine, "other_status": paired.other_status, "other_fixed": paired.other_fixed}
    second = next(x for x in bucket if x.engines[0] != lead.engines[0])
    return {"other_engine": second.engines[0], "other_status": second.vendor_status, "other_fixed": second.fixed_version}
