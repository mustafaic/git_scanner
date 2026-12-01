"""V3-2: Trivy imaj adaptoru -- rapor ayristirma (gercek ciktidan kirpilmis fixture), SBOM
temizleme, vendor Status -> fix_status esleme. Gercek Trivy ile birebir dogrulama:
docs/VERIFIED_FACTS.md (V3-2 satirlari)."""

import json
from pathlib import Path

import pytest

from adapters.trivy_image import (
    IMAGE_SBOM_FLAGS, SBOM_MATCH_FLAGS, count_sbom_components, parse_vulnerability_report, sanitize_cyclonedx,
)
from core.image_model import FIX_NO_FIX_YET, FIX_PATCH_AVAILABLE, FIX_UNKNOWN, FIX_WONT_FIX, fix_for

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "trivy_image" / "debian10_sbom_report_trimmed.json"


def test_command_flags_are_offline_and_vuln_only():
    for flags in (IMAGE_SBOM_FLAGS, SBOM_MATCH_FLAGS):
        for needed in ("--skip-db-update", "--offline-scan", "--disable-telemetry", "--skip-java-db-update"):
            assert needed in flags
    assert IMAGE_SBOM_FLAGS[IMAGE_SBOM_FLAGS.index("--scanners") + 1] == ""  # envanter: tarayici YOK
    assert SBOM_MATCH_FLAGS[SBOM_MATCH_FLAGS.index("--scanners") + 1] == "vuln"  # secret/misconfig YOK
    assert "--skip-check-update" not in SBOM_MATCH_FLAGS  # trivy sbom bunu kabul etmez (V3-0)
    assert "--image-config-scanners" not in IMAGE_SBOM_FLAGS + SBOM_MATCH_FLAGS


def test_java_archives_are_skipped_so_one_jar_cannot_fail_the_whole_image_inventory():
    patterns = IMAGE_SBOM_FLAGS[IMAGE_SBOM_FLAGS.index("--skip-files") + 1].split(",")
    assert patterns == ["**/*.[jJ][aA][rR]", "**/*.[wW][aA][rR]", "**/*.[eE][aA][rR]", "**/*.[pP][aA][rR]"]
    root = Path(__file__).resolve().parents[2] / "app" / "templates"
    for name in ("infra_images.html", "infra_image_detail.html"):  # gorunmeyen kapsam boslugu olmaz
        assert "Java arşivleri (JAR/WAR/EAR/PAR) taranmaz" in (root / name).read_text(encoding="utf-8"), name


def test_parse_real_report_fixture():
    rep = parse_vulnerability_report(FIXTURE.read_bytes())
    assert (rep.os_family, rep.os_name, rep.eosl) == ("debian", "10.13", True)
    assert len(rep.vulns) == 11 and rep.result_count == 1
    statuses = {v.vendor_status for v in rep.vulns}
    assert statuses == {"affected", "will_not_fix", "fixed"}
    fixed = [v for v in rep.vulns if v.vendor_status == "fixed"]
    assert fixed and all(v.fixed_version for v in fixed)
    v = rep.vulns[0]
    assert v.pkg_class == "os-pkgs" and v.pkg_type == "debian" and v.purl.startswith("pkg:deb/debian/")
    assert v.pkg_key == v.purl
    assert any(x.cvss_score is not None and x.cvss_source in ("nvd", "ghsa", "redhat") for x in rep.vulns)


def test_parse_ignores_image_config_secrets_and_unknown_fields():
    doc = {
        "Metadata": {
            "OS": {"Family": "alpine", "Name": "3.12.12", "EOSL": True},
            "ImageConfig": {"config": {"Env": ["DB_PASSWORD=hunter2-SECRET", "AWS_SECRET_ACCESS_KEY=abc"]}},
        },
        "Results": [{
            "Class": "os-pkgs", "Type": "alpine", "Target": "/x (alpine 3.12.12)",
            "Secrets": [{"Match": "AKIAIOSFODNN7EXAMPLE"}],
            "Vulnerabilities": [{
                "VulnerabilityID": "CVE-2024-0001", "PkgName": "musl", "InstalledVersion": "1.1.24-r10",
                "FixedVersion": "1.1.24-r11", "Status": "fixed", "Severity": "HIGH",
                "Description": "<script>alert(1)</script>", "References": ["http://evil"],
                "CVSS": {"nvd": {"V3Score": 7.5, "V3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}},
            }],
        }],
    }
    rep = parse_vulnerability_report(json.dumps(doc).encode())
    blob = repr(rep)
    for secret in ("hunter2", "AKIAIOSFODNN7EXAMPLE", "AWS_SECRET", "<script>", "evil"):
        assert secret not in blob
    v = rep.vulns[0]
    assert (v.vuln_id, v.package_name, v.fixed_version, v.cvss_score, v.cvss_source) == ("CVE-2024-0001", "musl", "1.1.24-r11", 7.5, "nvd")
    assert v.pkg_key == "os-pkgs:alpine:musl"  # PURL yoksa


def test_parse_skips_not_affected_dedupes_and_validates_fields():
    base = {"VulnerabilityID": "CVE-1", "PkgName": "p", "InstalledVersion": "1", "Severity": "BOGUS"}
    doc = {"Results": [{"Class": "lang-pkgs", "Type": "npm", "Vulnerabilities": [
        base, dict(base), {**base, "VulnerabilityID": "CVE-2", "Status": "not_affected"},
        {**base, "VulnerabilityID": "CVE-3", "CVSS": {"nvd": {"V3Score": 99}, "ghsa": {"V3Score": True}}},
        {"PkgName": "x"}, "garbage", {**base, "VulnerabilityID": "CVE-4", "PkgName": "n" * 1000},
    ]}, {"Class": "secret", "Vulnerabilities": [base]}, "junk"]}
    rep = parse_vulnerability_report(json.dumps(doc).encode())
    ids = [(v.vuln_id, v.severity_label, v.cvss_score) for v in rep.vulns]
    assert ids == [("CVE-1", None, None), ("CVE-3", None, None), ("CVE-4", None, None)]
    assert len(rep.vulns[2].package_name) == 300


@pytest.mark.parametrize("raw", [b"", b"not json", b"[]", b"null", b'{"Results": 5}', b"\xff\xfe"])
def test_parse_garbage_raises_value_error(raw):
    with pytest.raises(ValueError):
        parse_vulnerability_report(raw)


def test_parse_empty_results_is_valid_clean_scan():
    rep = parse_vulnerability_report(b'{"Metadata": {"OS": {"Family": "debian", "Name": "12"}}, "Results": null}')
    assert rep.vulns == [] and rep.os_family == "debian" and rep.eosl is None


def test_cvss_source_priority_is_deterministic():
    doc = {"Results": [{"Class": "os-pkgs", "Type": "debian", "Vulnerabilities": [{
        "VulnerabilityID": "CVE-9", "PkgName": "p", "InstalledVersion": "1",
        "CVSS": {"redhat": {"V3Score": 9.0}, "zzz": {"V3Score": 1.0}, "nvd": {"V2Score": 5.0}, "ghsa": {"V3Score": 7.0, "V3Vector": "CVSS:3.1/AV:N"}},
    }]}]}
    v = parse_vulnerability_report(json.dumps(doc).encode()).vulns[0]
    assert (v.cvss_score, v.cvss_source) == (7.0, "ghsa")  # nvd'de V3 yok -> ghsa > redhat


def test_sanitize_cyclonedx_drops_untrusted_text_keeps_matching_fields():
    sbom = {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:x", "version": 1,
        "metadata": {"component": {"type": "container", "name": "img", "properties": [{"name": "aquasecurity:trivy:Size", "value": "5"}]},
                     "tools": {"components": [{"name": "trivy"}]}},
        "components": [
            {"type": "operating-system", "name": "debian", "version": "10.13", "bom-ref": "os",
             "properties": [{"name": "aquasecurity:trivy:Class", "value": "os-pkgs"}, {"name": "aquasecurity:trivy:Type", "value": "debian"}]},
            {"type": "library", "name": "adduser", "version": "3.118", "purl": "pkg:deb/debian/adduser@3.118", "bom-ref": "pkg:deb/x",
             "supplier": {"name": "<img src=x onerror=alert(1)>"}, "licenses": [{"license": {"id": "GPL"}}],
             "hashes": [{"alg": "SHA-256", "content": "ab"}], "description": "x" * 5000,
             "properties": [{"name": "aquasecurity:trivy:SrcName", "value": "adduser"}, {"name": "big", "value": "y" * 9000}, {"name": 5, "value": 6}]},
        ],
        "dependencies": [{"ref": "os", "dependsOn": []}, "junk"],
        "vulnerabilities": [{"id": "CVE-1"}],
    }
    out = json.loads(sanitize_cyclonedx(json.dumps(sbom).encode()))
    lib = next(c for c in out["components"] if c["type"] == "library")
    assert lib["purl"] == "pkg:deb/debian/adduser@3.118" and lib["version"] == "3.118"
    for dropped in ("supplier", "licenses", "hashes", "description"):
        assert dropped not in lib
    props = {p["name"]: p["value"] for p in lib["properties"]}
    assert props["aquasecurity:trivy:SrcName"] == "adduser" and len(props["big"]) == 500 and 5 not in props
    assert "vulnerabilities" not in out and out["dependencies"] == [{"ref": "os", "dependsOn": []}]
    assert count_sbom_components(json.dumps(out).encode()) == 1


@pytest.mark.parametrize("raw", [b"", b"nope", b"[]", b'{"bomFormat": "SPDX"}', b"\xff"])
def test_sanitize_rejects_non_cyclonedx(raw):
    with pytest.raises(ValueError):
        sanitize_cyclonedx(raw)


def test_sanitize_rejects_oversize():
    with pytest.raises(ValueError, match="sbom_too_large"):
        sanitize_cyclonedx(b"x" * (41 * 1024 * 1024))


@pytest.mark.parametrize(
    "status,fixed,expected",
    [
        ("fixed", "1.2.3", (FIX_PATCH_AVAILABLE, "1.2.3")),
        ("affected", None, (FIX_NO_FIX_YET, None)),
        ("fix_deferred", None, (FIX_NO_FIX_YET, None)),
        ("under_investigation", None, (FIX_NO_FIX_YET, None)),
        ("end_of_life", None, (FIX_NO_FIX_YET, None)),
        ("will_not_fix", None, (FIX_WONT_FIX, None)),
        ("will_not_fix", "9", (FIX_WONT_FIX, None)),
        (None, "2.0", (FIX_PATCH_AVAILABLE, "2.0")),
        ("unknown", "2.0", (FIX_PATCH_AVAILABLE, "2.0")),
        (None, None, (FIX_UNKNOWN, None)),
        ("something_new", None, (FIX_UNKNOWN, None)),
    ],
)
def test_fix_status_mapping(status, fixed, expected):
    assert fix_for(status, fixed) == expected
