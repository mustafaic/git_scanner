"""Dependabot karsilastirma aracinin V3 kapsami (core/dependabot_compare.py)."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.dependabot_compare import (  # noqa: E402
    EXPLAIN_GIT_URL, EXPLAIN_PNPM_DEV_ONLY, EXPLAIN_UNEXPLAINED, EXPLAIN_UNMATCHED, EXPLAIN_UNPINNED,
    EXPLAIN_UNRECOGNIZED_MANIFEST, EXPLAIN_VENDORED, FindingLite, classify_missed_alert, compare_alerts_to_findings,
    missed_alert_id_prefixes,
)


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
