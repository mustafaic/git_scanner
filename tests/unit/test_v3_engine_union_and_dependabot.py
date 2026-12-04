"""R8: iki motorun FARKLI sonuc verdigi fixture (tools/engine_union.py) ve
Dependabot karsilastirma aracinin V3 kapsami (core/dependabot_compare.py)."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))

from core.dependabot_compare import (  # noqa: E402
    EXPLAIN_GIT_URL, EXPLAIN_PNPM_DEV_ONLY, EXPLAIN_UNEXPLAINED, EXPLAIN_UNMATCHED, EXPLAIN_UNPINNED,
    EXPLAIN_UNRECOGNIZED_MANIFEST, EXPLAIN_VENDORED, FindingLite, classify_missed_alert, compare_alerts_to_findings,
    missed_alert_id_prefixes,
)
from engine_union import compare, load_osv, load_trivy  # noqa: E402


# --- iki motorun ayristigi fixture (V3-0 spike'inin gercek sonuclarindan) -------

def _osv_doc():
    def pkg(eco, name, ver, *vulns):
        return {"package": {"ecosystem": eco, "name": name, "version": ver}, "vulnerabilities": [{"id": i, "aliases": a} for i, a in vulns]}
    return {"results": [{"packages": [
        pkg("npm", "lodash", "4.17.15", ("GHSA-p6mc-m468-83gw", ["CVE-2020-8203"])),
        pkg("crates.io", "rust-crypto", "0.2.36", ("RUSTSEC-2016-0005", [])),                       # yalniz OSV, CVE/GHSA'siz
        pkg("crates.io", "smallvec", "0.6.9", ("RUSTSEC-2019-0009", ["GHSA-66p5-j55p-vcf6", "CVE-2019-15551"])),
        pkg("PyPI", "Django", "2.2.0", ("PYSEC-2019-12", ["CVE-2019-14234", "GHSA-6r97-cj55-9hrq"])),
        pkg("PyPI", "embiggen", "0.11.97", ("MAL-2026-5314", ["PYSEC-2026-231"])),                  # yalniz OSV, kotu amacli paket
    ]}]}


def _trivy_doc():
    def v(name, ver, vid, vendor=()):
        return {"PkgName": name, "InstalledVersion": ver, "VulnerabilityID": vid, "VendorIDs": list(vendor)}
    return {"Results": [{"Vulnerabilities": [
        v("lodash", "4.17.15", "CVE-2020-8203", ["GHSA-p6mc-m468-83gw"]),
        v("lodash", "4.17.15", "NSWG-ECO-516"),                                                      # yalniz Trivy
        v("smallvec", "0.6.9", "CVE-2019-15551", ["GHSA-66p5-j55p-vcf6"]),
        v("django", "2.2.0", "CVE-2019-14234"),                                                      # PEP 503 adi: 'django' == 'Django'
    ]}]}


def test_engine_union_clusters_by_id_and_alias_and_isolates_engine_only_findings():
    result = compare(load_osv(_osv_doc()), load_trivy(_trivy_doc()))
    assert result["both"] == 3  # lodash(GHSA<->CVE alias), smallvec, Django (ad normalizasyonu + alias)
    only_osv = {tuple(i["ids"]) for i in result["only_osv"]}
    assert only_osv == {("RUSTSEC-2016-0005",), ("MAL-2026-5314", "PYSEC-2026-231")}
    assert [i["ids"] for i in result["only_trivy"]] == [["NSWG-ECO-516"]]
    # CVE'siz kimlikler yalniz OSV tarafinda: R1'in asil bulgusu
    assert result["only_osv_id_prefixes"] == {"RUSTSEC": 1, "MAL": 1, "PYSEC": 1}
    assert result["only_trivy_id_prefixes"] == {"NSWG": 1}


def test_engine_union_identical_engines_have_no_unique_findings():
    result = compare(load_osv(_osv_doc()), load_osv(_osv_doc()))
    assert result["only_osv"] == [] and result["only_trivy"] == []


# --- Dependabot kapsami ---------------------------------------------------------

def _alert(number, ecosystem="npm", manifest="package-lock.json", name="pkg", ghsa="GHSA-aaaa", cve=None):
    return {"number": number, "dependency": {"package": {"ecosystem": ecosystem, "name": name}, "manifest_path": manifest},
            "security_advisory": {"ghsa_id": ghsa, "cve_id": cve, "identifiers": []}}


def test_alert_matched_only_by_manifest_range_is_counted_separately():
    findings = [FindingLite("pkg", "npm", "GHSA-aaaa", origin="manifest"),
                FindingLite("pkg", "npm", "GHSA-bbbb", origin="lockfile")]
    res = compare_alerts_to_findings("a/b", [_alert(1, ghsa="GHSA-aaaa"), _alert(2, ghsa="GHSA-bbbb")], findings)
    assert res.matched_alert_numbers == [1, 2]
    assert res.matched_only_via_manifest_alert_numbers == [1]


def test_default_origin_is_lockfile_for_backward_compatibility():
    assert FindingLite("p", "npm", "X").origin == "lockfile"


def test_missed_alerts_are_explained_by_known_blind_spots():
    spots = {"unpinned_requirement": {"count": 2, "samples": ["requirements.txt: flask"]},
             "git_url_dependency": {"count": 1, "samples": ["package-lock.json: git+https://x/y#my-fork"]}}
    cases = {
        EXPLAIN_VENDORED: _alert(1, manifest="vendor/lib/package-lock.json"),
        EXPLAIN_UNRECOGNIZED_MANIFEST: _alert(2, ecosystem="maven", manifest="service/pom.xml"),
        EXPLAIN_UNPINNED: _alert(3, ecosystem="pip", manifest="requirements.txt"),
        EXPLAIN_GIT_URL: _alert(4, name="my-fork"),
        EXPLAIN_PNPM_DEV_ONLY: _alert(5, manifest="pnpm-lock.yaml"),
        EXPLAIN_UNMATCHED: _alert(6, ecosystem="pip", manifest="Pipfile.lock", name="Django"),
        EXPLAIN_UNEXPLAINED: _alert(7, manifest="package-lock.json", name="totally-new"),
    }
    for expected, alert in cases.items():
        assert classify_missed_alert(alert, spots, ["PyPI:django@2.2.0"]) == expected, expected


def test_missed_alert_id_prefix_mix_exposes_non_cve_misses():
    alerts = [_alert(1, ghsa="GHSA-x", cve="CVE-2020-1"), _alert(2, ghsa="GHSA-y")]
    assert missed_alert_id_prefixes(alerts, [1, 2]) == {"GHSA": 2, "CVE": 1}
