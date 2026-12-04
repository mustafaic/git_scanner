"""A3: ikinci motor (K4), kaynak paket gruplama (S6), runtime paketleri (S5), RHEL kapisi.

Fiksturler GERCEK Trivy 0.76.2 / Grype 0.122.1 / OSV-Scanner 2.7.0 ciktilarindan secilmis kayitlardir
(tests/fixtures/engines, 2026-12-01, agsiz)."""

from __future__ import annotations

import json
import stat
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from adapters.grype import grype_env, parse_report  # noqa: E402
from adapters.osv_scanner import parse as parse_osv  # noqa: E402
from adapters.trivy_image import ParsedVuln, parse_vulnerability_report  # noqa: E402
from core.engine_union import group_by_source, merge_engines  # noqa: E402
from core.host_collector import build_host_sbom, parse_collector_output  # noqa: E402
from core.image_model import engine_conflict, host_fix_fn  # noqa: E402
from core.rhel_gate import rhel_blocked, rhel_unverified  # noqa: E402
from core.runtime_modules import (  # noqa: E402
    build_runtime_sbom, modules_for, parse_runtime_matches, runtime_components, upstream_version,
)
from core.sbom_dialect import PackageIndex, os_packages, to_grype_sbom  # noqa: E402
from orchestrator import grype_db  # noqa: E402

FX = Path(__file__).resolve().parents[1] / "fixtures" / "engines"


def _real(label):
    sbom = _sbom(label)
    trivy = parse_vulnerability_report((FX / f"backport_{label}.trivy.json").read_bytes()).vulns
    grype = parse_report((FX / f"backport_{label}.grype.json").read_bytes()).vulns
    return PackageIndex(os_packages(sbom)), trivy, grype


def _sbom(label):
    snap = parse_collector_output((FX / f"backport_{label}.collector.txt").read_bytes())
    return build_host_sbom(snap, snap.packages)


def _v(vuln_id="CVE-2099-1", name="libssl3", version="3.0.1-1", engine="trivy", aliases=(), status="fixed", fixed="3.0.2", score=None):
    return ParsedVuln(
        pkg_class="os-pkgs", pkg_type="debian", package_name=name, version=version, purl=f"pkg:deb/debian/{name}@{version}",
        pkg_key=f"pkg:deb/debian/{name}@{version}", vuln_id=vuln_id, aliases=list(aliases), severity_label="HIGH",
        cvss_score=score, cvss_vector=None, cvss_source=None, data_source="debian", vendor_status=status,
        fixed_version=fixed, engines=(engine,))


# --- backport (gercek motor ciktilari) --------------------------------------------------------------


def test_backported_debian_fix_is_not_reported_for_the_patched_package_by_either_engine():
    """glibc 2.36-9+deb12u3 ust surum olarak hala 2.36; upstream karsilastirmasi yapan biri yanlis alarm verirdi."""
    for label, expected in (("old", True), ("patched", False)):
        index, trivy, grype = _real(label)
        for engine in (trivy, grype):
            assert (("libc6", "CVE-2023-4911") in {(v.package_name, v.vuln_id) for v in engine}) is expected, label


def test_real_outputs_merge_and_group_into_one_finding_per_source_package():
    index, trivy, grype = _real("old")
    merged = merge_engines(trivy, grype, index)
    assert len(merged) == len(trivy) == 6 and all(v.engines == ("trivy", "grype") for v in merged)
    grouped = group_by_source(merged, index)
    assert sorted(v.vuln_id for v in grouped) == ["CVE-2010-4756", "CVE-2019-9192", "CVE-2023-4911"]
    looney = next(v for v in grouped if v.vuln_id == "CVE-2023-4911")
    assert (looney.source_package, looney.package_name, looney.version) == ("glibc", "glibc", "2.36-9+deb12u2")
    assert [n for n, _ in looney.binaries] == ["libc-bin", "libc6"] and looney.pkg_key == "src:debian:glibc"
    assert engine_conflict(looney, host_fix_fn("debian")) is None


# --- birlestirme kurallari --------------------------------------------------------------------------


def _merge(primary, secondary):
    return merge_engines(primary, secondary, PackageIndex([]))


def test_engine_only_findings_are_kept_and_attributed():
    out = _merge([_v("CVE-2099-1")], [_v("CVE-2099-2", engine="grype")])
    assert [(v.vuln_id, v.engines) for v in out] == [("CVE-2099-1", ("trivy",)), ("CVE-2099-2", ("grype",))]


def test_alias_merges_but_vendor_advisory_bundles_do_not():
    merged = _merge([_v("CVE-2099-1")], [_v("GHSA-aaaa-bbbb-cccc", engine="grype", aliases=["CVE-2099-1"])])
    assert len(merged) == 1 and merged[0].vuln_id == "CVE-2099-1" and "GHSA-aaaa-bbbb-cccc" in merged[0].aliases
    separate = _merge([_v("CVE-2099-1", aliases=["RHSA-2026:1"])],
                      [_v("CVE-2099-2", engine="grype", aliases=["RHSA-2026:1"])])
    assert [v.vuln_id for v in separate] == ["CVE-2099-1", "CVE-2099-2"], "ayni danisma farkli CVE'leri birlestirmez"


def test_conflict_between_engines_is_recorded_and_primary_values_win():
    merged = _merge([_v(status="affected", fixed=None)], [_v(engine="grype", status="fixed", fixed="9.9")])[0]
    fix = host_fix_fn("debian")
    assert fix(merged)[:2] == ("NO_FIX_YET", None)
    assert engine_conflict(merged, fix) == "grype: PATCH_AVAILABLE 9.9"
    for second in ("will_not_fix", None):
        no_fix = _merge([_v(status="affected", fixed=None)], [_v(engine="grype", status=second, fixed=None)])[0]
        assert engine_conflict(no_fix, fix) is None, "iki motor da yama yok diyor"
    versions = _merge([_v(fixed="1.0-2")], [_v(engine="grype", fixed="1.0-3")])[0]
    assert engine_conflict(versions, fix) == "grype: PATCH_AVAILABLE 1.0-3"
    agree = _merge([_v(fixed="1.0-2")], [_v(engine="grype", fixed="0:1.0-2")])[0]
    assert engine_conflict(agree, fix) is None


def test_epoch_spelling_differences_still_match():
    out = _merge([_v(version="8.2-1.el9")], [_v(engine="grype", version="2:8.2-1.el9")])
    assert len(out) == 1 and out[0].engines == ("trivy", "grype") and out[0].version == "8.2-1.el9"


def test_grouping_unions_engines_across_binaries_of_one_source():
    sbom = json.dumps({"components": [
        {"type": "library", "name": n, "version": "3.0.1-1", "purl": f"pkg:deb/debian/{n}@3.0.1-1", "properties": [
            {"name": "aquasecurity:trivy:SrcName", "value": "openssl"}, {"name": "aquasecurity:trivy:SrcVersion", "value": "3.0.1-1"}]}
        for n in ("libssl3", "openssl")]}).encode()
    index = PackageIndex(os_packages(sbom))
    merged = merge_engines([_v(name="libssl3", score=5.0)], [_v(name="openssl", engine="grype", status="affected", fixed=None, score=9.1)], index)
    grouped = group_by_source(merged, index)
    assert len(grouped) == 1
    one = grouped[0]
    assert one.engines == ("trivy", "grype") and one.cvss_score == 9.1 and one.vendor_status == "fixed"
    assert engine_conflict(one, host_fix_fn("debian")) == "grype: NO_FIX_YET"


def test_coreutils_transition_package_findings_are_flagged_not_hidden():
    sbom = json.dumps({"components": [
        {"type": "library", "name": "coreutils", "version": "9.5-1+0.0.0~ubuntu25",
         "purl": "pkg:deb/ubuntu/coreutils@9.5-1+0.0.0~ubuntu25", "properties": [
             {"name": "aquasecurity:trivy:SrcName", "value": "coreutils-from"},
             {"name": "aquasecurity:trivy:SrcVersion", "value": "0.0.0~ubuntu25"}]}]}).encode()
    grouped = group_by_source(
        [_v(name="coreutils", version="9.5-1+0.0.0~ubuntu25", engine="grype", fixed="9.7-3ubuntu2.1")],
        PackageIndex(os_packages(sbom)))
    assert len(grouped) == 1 and grouped[0].note == "transition_package"
    assert host_fix_fn("ubuntu")(grouped[0]) == ("PATCH_AVAILABLE", "9.7-3ubuntu2.1", "transition_package")


# --- SBOM lehcesi -----------------------------------------------------------------------------------


def _component(purl, name, version, **props):
    return {"type": "library", "name": name, "version": version, "purl": purl,
            "properties": [{"name": f"aquasecurity:trivy:{k}", "value": v} for k, v in props.items()]}


@pytest.mark.parametrize("component,expected", [
    (_component("pkg:deb/debian/libssl3@3-1?arch=amd64&distro=debian-12", "libssl3", "3-1", SrcName="openssl", SrcVersion="3-1"),
     "upstream=openssl%403-1"),
    (_component("pkg:deb/debian/a@1?arch=amd64", "a", "1", SrcName="s", SrcVersion="2", SrcEpoch="3"), "upstream=s%403%3A2"),
    (_component("pkg:rpm/redhat/vim@8-1.el9?epoch=2", "vim", "8-1.el9", SrcName="vim", SrcVersion="8", SrcRelease="1.el9", SrcEpoch="2"),
     "upstream=vim-8-1.el9.src.rpm"),
    (_component("pkg:apk/alpine/libcrypto3@3-r0?distro=alpine-3.18", "libcrypto3", "3-r0", SrcName="openssl", SrcVersion="3-r0"),
     "upstream=openssl"),
])
def test_grype_dialect_adds_the_source_package_to_the_purl(component, expected):
    doc = {"specVersion": "1.5", "components": [{"type": "operating-system", "name": "x", "version": "1"}, component]}
    out = json.loads(to_grype_sbom(json.dumps(doc).encode()))
    assert out["components"][0]["type"] == "operating-system" and out["components"][1]["purl"].endswith(expected)


def test_grype_dialect_drops_language_packages_and_needs_an_operating_system():
    npm = _component("pkg:npm/lodash@1", "lodash", "1")
    deb = _component("pkg:deb/debian/a@1", "a", "1")
    system = {"type": "operating-system", "name": "debian", "version": "12"}
    out = json.loads(to_grype_sbom(json.dumps({"components": [system, npm, deb]}).encode()))
    assert [c.get("name") for c in out["components"]] == ["debian", "a"]
    assert to_grype_sbom(json.dumps({"components": [system, npm]}).encode()) is None
    assert to_grype_sbom(json.dumps({"components": [deb]}).encode()) is None
    for bad in (b"\xff", b"[]", b"{oops"):
        with pytest.raises(ValueError):
            to_grype_sbom(bad)


# --- grype adaptoru ----------------------------------------------------------------------------------


def _match(vuln_id, kind="deb", match_type="exact-direct-match", state="fixed", versions=("2",), severity="Negligible", related=(), advisories=()):
    return {"artifact": {"name": "a", "version": "1", "type": kind, "purl": "pkg:deb/debian/a@1"},
            "matchDetails": [{"type": match_type}], "relatedVulnerabilities": [{"id": i} for i in related],
            "vulnerability": {"id": vuln_id, "severity": severity, "namespace": "debian:distro:debian:12",
                              "advisories": [{"id": i} for i in advisories],
                              "fix": {"state": state, "versions": list(versions)}}}


def _grype(*matches, distro="debian"):
    return json.dumps({"matches": list(matches), "distro": {"name": distro, "version": "12"}, "descriptor": {}}).encode()


def test_grype_parser_skips_cpe_only_and_language_matches_and_maps_states():
    report = parse_report(_grype(
        _match("CVE-1", match_type="cpe-match"), _match("CVE-2", kind="npm"), _match("CVE-3"),
        _match("CVE-4", state="not-fixed", versions=()), _match("CVE-5", state="wont-fix", versions=()),
        _match("CVE-6", state="unknown", versions=()), _match("CVE-7", versions=("0:1.2-3.el8",))))
    got = {v.vuln_id: (v.vendor_status, v.fixed_version) for v in report.vulns}
    assert got == {"CVE-3": ("fixed", "2"), "CVE-4": ("affected", None), "CVE-5": ("will_not_fix", None),
                   "CVE-6": (None, None), "CVE-7": ("fixed", "1.2-3.el8")}
    assert report.skipped_cpe == 1 and report.vulns[0].severity_label == "LOW" and report.vulns[0].engines == ("grype",)


def test_grype_aliases_never_merge_multiple_related_ids():
    report = parse_report(_grype(
        _match("GHSA-x", related=["CVE-9"], advisories=["RHSA-1"]), _match("ALAS-1", related=["CVE-1", "CVE-2"])))
    assert report.vulns[0].aliases == ["RHSA-1", "CVE-9"] and report.vulns[1].aliases == []


@pytest.mark.parametrize("raw", [b"", b"x", b"[]", b'{"matches": {}}', b'{"matches": []}', b"\xff"])
def test_grype_parser_rejects_bad_reports(raw):
    with pytest.raises(ValueError):
        parse_report(raw)


def test_grype_runs_fully_offline_without_extended_support_channels():
    env = grype_env("/db/v-1")
    assert env["GRYPE_DB_AUTO_UPDATE"] == env["GRYPE_CHECK_FOR_APP_UPDATE"] == env["GRYPE_EXTERNAL_SOURCES_ENABLE"] == "false"
    assert env["GRYPE_FIX_CHANNEL_UBUNTU_ESM_APPLY"] == env["GRYPE_FIX_CHANNEL_REDHAT_EUS_APPLY"] == "never"
    assert "DATABASE_URL" not in env


# --- grype DB mirror ----------------------------------------------------------------------------------


def _fake_grype(tmp_path: Path, body: str) -> str:
    script = tmp_path / "grype"
    script.write_text("#!/bin/sh\n" + body + "\n", encoding="ascii")
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return str(script)


GOOD = '''if [ "$2" = update ]; then mkdir -p "$GRYPE_DB_CACHE_DIR/6"; head -c 4096 /dev/zero > "$GRYPE_DB_CACHE_DIR/6/vulnerability.db"
else echo '{"built":"%s","valid":true,"schemaVersion":"v6"}'; fi'''


def test_grype_db_is_published_atomically_and_failures_keep_the_active_one(tmp_path, monkeypatch):
    monkeypatch.setattr(grype_db, "MIN_DB_BYTES", 1000)
    root = tmp_path / "db"
    sync = lambda body, **kw: grype_db.sync_grype_db(_fake_grype(tmp_path, body), root, min_free_bytes=1, **kw)  # noqa: E731
    assert sync(GOOD % "2026-11-30T06:00:00Z").succeeded
    first = grype_db.current_grype_db(root)
    assert first is not None and first.updated_at.year == 2026
    assert sync("exit 3", min_age_hours=10**6).checksum == "skipped_up_to_date"
    for body, error in (
        ("exit 3", "grype_exit_3"), ('[ "$2" = update ] || echo nope', "status_unparseable"),
        ('[ "$2" = update ] || echo \'{"built":"2026-12-01T00:00:00Z","valid":false}\'', "status_invalid"),
        ('[ "$2" = update ] || echo \'{"built":"2026-12-01T00:00:00Z","valid":true}\'', "db_missing_or_truncated"),
    ):
        result = sync(body, force=True)
        assert not result.succeeded and result.error.startswith(error), (body, result.error)
        assert grype_db.current_grype_db(root).version == first.version
    assert sync(GOOD % "2026-12-01T06:00:00Z", force=True).succeeded
    assert grype_db.current_grype_db(root).version != first.version
    assert not list(root.glob(".dl-*"))


@pytest.mark.parametrize("current", ["", "../../etc", "v-1", "v-123456789"])
def test_grype_db_pointer_is_validated(tmp_path, current):
    (tmp_path / "CURRENT").write_text(current)
    assert grype_db.current_grype_db(tmp_path) is None


# --- S5 runtime paketleri ----------------------------------------------------------------------------


@pytest.mark.parametrize("version,fmt,expected", [
    ("5:26.1.3-1~debian.12~bookworm", "dpkg", "26.1.3"), ("5:28.0.0~rc.1-1~ubuntu.24.04~noble", "dpkg", "28.0.0-rc.1"),
    ("1.7.27-1", "dpkg", "1.7.27"), ("26.1.3", "rpm", "26.1.3"), ("1.1.12+azure-1", "dpkg", "1.1.12"),
    ("20.10", "dpkg", None), ("abc", "rpm", None), ("1.2.3; rm -rf /", "rpm", None),
])
def test_upstream_version_extraction(version, fmt, expected):
    assert upstream_version(version, fmt) == expected


def test_module_paths_follow_the_go_major_version_convention():
    assert modules_for("containerd.io", "1.7.1") == ["github.com/containerd/containerd"]
    assert modules_for("containerd.io", "2.2.0") == ["github.com/containerd/containerd/v2"]
    assert modules_for("docker-compose-plugin", "5.0.1") == ["github.com/docker/compose/v5"]
    assert modules_for("docker-ce", "29.0.0") == ["github.com/docker/docker", "github.com/moby/moby"]


class _P:
    def __init__(self, name, version):
        self.name, self.version, self.release = name, version, ""


OLD_RUNTIME = [_P("docker-ce", "5:26.1.3-1~debian.12~bookworm"), _P("containerd.io", "1.7.13-1"),
               _P("docker-ce-cli", "5:26.1.3-1~debian.12~bookworm"), _P("docker-compose-plugin", "2.27.0-1~debian.12~bookworm"),
               _P("docker-buildx-plugin", "0.14.0-1~debian.12~bookworm")]
NEW_RUNTIME = [_P("docker-ce", "5:29.5.0-1~debian.12~bookworm"), _P("containerd.io", "2.3.7-1")]


def test_unmapped_runtime_packages_are_reported_not_assessed():
    components, unassessed = runtime_components(
        [_P("docker-ce", "bozuk"), _P("docker-scan-plugin", "1"), _P("containerd.io", "1.7.13-1"), _P("nginx", "1.0.0")], "dpkg")
    assert [c["package"] for c in components] == ["containerd.io"]
    assert {(u["package"], u["reason"]) for u in unassessed} == {
        ("docker-ce", "version_unmappable"), ("docker-scan-plugin", "no_module_mapping"),
        ("runc (containerd.io içinde)", "embedded_version_unknown")}


def test_real_osv_output_for_an_old_docker_host():
    components, _ = runtime_components(OLD_RUNTIME, "dpkg")
    assert b"pkg:golang/github.com/containerd/containerd@1.7.13" in build_runtime_sbom(components)
    vulns = parse_runtime_matches(parse_osv((FX / "runtime_old.osv.json").read_bytes()), components)
    by_package = {}
    for v in vulns:
        by_package.setdefault(v.source_package, []).append(v)
    assert {p: len(v) for p, v in by_package.items()} == {
        "docker-ce": 7, "containerd.io": 8, "docker-ce-cli": 1, "docker-compose-plugin": 1, "docker-buildx-plugin": 1}
    ids = [v.vuln_id for v in vulns]
    assert len(set((v.source_package, v.vuln_id) for v in vulns)) == len(ids) and all(i.startswith("CVE-") for i in ids)
    authz = next(v for v in vulns if v.vuln_id == "CVE-2024-41110")
    assert authz.severity_label == "CRITICAL" and "26.1.5" in authz.fixed_version and "+incompatible" not in authz.fixed_version
    assert authz.note == "upstream_mapping" and authz.engines == ("osv-go",) and authz.pkg_class == "runtime"


def test_advisories_without_an_upper_bound_are_flagged_for_manual_check():
    components, _ = runtime_components(NEW_RUNTIME, "dpkg")
    vulns = parse_runtime_matches(parse_osv((FX / "runtime_new.osv.json").read_bytes()), components)
    assert len(vulns) == 5 and {v.source_package for v in vulns} == {"docker-ce"}
    assert {(v.note, v.vendor_status, v.fixed_version) for v in vulns} == {("range_unbounded", None, None)}
    assert host_fix_fn("debian")(vulns[0]) == ("FIX_UNKNOWN", None, "range_unbounded")


# --- RHEL kapisi ---------------------------------------------------------------------------------------


@pytest.mark.parametrize("os_id,env,validated,blocked,unverified", [
    ("rhel", "prod", False, True, True), ("rhel", "nonprod", False, False, True), ("rhel", "prod", True, False, False),
    ("debian", "prod", False, False, False), (None, "prod", False, False, False), ("rhel", "baska", False, True, True),
])
def test_rhel_gate(os_id, env, validated, blocked, unverified):
    assert rhel_blocked(os_id, env, validated) is blocked and rhel_unverified(os_id, validated) is unverified


def test_rhel_gate_is_closed_by_default():
    from core.config import load_settings

    assert load_settings().rhel_validated is False
