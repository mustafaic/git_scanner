"""V3-3 S2-S4: toplayici ciktisi ayristirma (GERCEK Debian/Ubuntu/UBI ciktilari), zehirli girdi, kernel filtresi,
3. parti siniflama, SBOM bicimi."""

import json
from pathlib import Path

from types import SimpleNamespace

import pytest

from core.host_collector import unsupported_runtime_reason  # noqa: E402
from core.host_collector import (
    CollectorError, HostPackage, HostSnapshot, build_host_sbom, classify_third_party, filter_kernel_packages,
    mark_third_party, parse_collector_output,
)

FX = Path(__file__).resolve().parents[1] / "fixtures" / "host_collector"
DEB, UBU, UBI = ((FX / n).read_bytes() for n in ("deb10.txt", "ubuntu2004.txt", "ubi84.txt"))


def test_parse_real_outputs():
    d = parse_collector_output(DEB)
    assert (d.os_id, d.os_version_id, d.pkg_format) == ("debian", "10", "dpkg") and len(d.packages) == 84 and d.invalid_lines == 0
    zlib = next(p for p in d.packages if p.name == "zlib1g")
    assert (zlib.version, zlib.src_name, zlib.src_version) == ("1:1.2.11.dfsg-1+deb10u2", "zlib", "1:1.2.11.dfsg-1+deb10u2")
    u = parse_collector_output(UBU)
    assert (u.os_id, u.os_version_id, u.pkg_format) == ("ubuntu", "20.04", "dpkg") and len(u.packages) > 50
    r = parse_collector_output(UBI)
    assert (r.os_id, r.os_version_id, r.pkg_format) == ("rhel", "8.4", "rpm") and len(r.packages) > 100
    tz = next(p for p in r.packages if p.name == "tzdata")
    assert (tz.version, tz.release, tz.arch, tz.src_name, tz.src_version, tz.src_release, tz.vendor, tz.epoch) == (
        "2021c", "1.el8", "noarch", "tzdata", "2021c", "1.el8", "Red Hat, Inc.", "")
    assert not any(p.name == "gpg-pubkey" for p in r.packages)


def test_debian_source_package_differs_from_binary_for_some_packages():
    d = parse_collector_output(DEB)
    assert any(p.name != p.src_name for p in d.packages)  # libc-bin -> glibc (source bilgisi ZORUNLU, V3-0)


def test_official_distro_packages_are_not_flagged_third_party():
    for raw in (DEB, UBU, UBI):
        s = parse_collector_output(raw)
        mark_third_party(s)
        assert [p.name for p in s.packages if p.third_party] == []


def test_sbom_structure_for_each_family():
    for raw, os_type, ver, purl_prefix in ((DEB, "debian", "10", "pkg:deb/debian/"), (UBU, "ubuntu", "20.04", "pkg:deb/ubuntu/"), (UBI, "redhat", "8.4", "pkg:rpm/redhat/")):
        s = parse_collector_output(raw)
        doc = json.loads(build_host_sbom(s, s.packages))
        assert doc["bomFormat"] == "CycloneDX"
        os_c = doc["components"][0]
        assert (os_c["type"], os_c["name"], os_c["version"]) == ("operating-system", os_type, ver)
        libs = doc["components"][1:]
        assert len(libs) == len(s.packages) and all(c["purl"].startswith(purl_prefix) for c in libs)
        props = {p["name"].split(":")[-1] for c in libs for p in c["properties"]}
        assert {"SrcName", "SrcVersion", "PkgID"} <= props
        if os_type == "redhat":
            assert {"SrcRelease", "Arch"} <= props
    # Ubuntu epoch'lu surum purl'de kodlanir
    s = parse_collector_output(UBU)
    doc = json.loads(build_host_sbom(s, s.packages))
    assert any("%3A" in c["purl"] for c in doc["components"][1:])


def test_unsupported_os_is_refused_not_guessed():
    raw = UBU.replace(b"ID=ubuntu", b"ID=arch").replace(b"ID_LIKE=debian", b"ID_LIKE=x")
    s = parse_collector_output(raw)
    with pytest.raises(CollectorError, match="os_unsupported"):
        build_host_sbom(s, s.packages)


def _hdr(body: str) -> bytes:
    return ("SCANNER-COLLECT 1\n[os-release]\nID=debian\nVERSION_ID=\"12\"\n[kernel]\n6.1.0-18-amd64\n" + body + "[end]\n").encode()


GOOD_PKG = "[packages-dpkg]\nbash\t5.2-1\tamd64\tbash\t5.2-1\tii \tDebian <a@debian.org>\n"


@pytest.mark.parametrize(
    "raw,reason",
    [
        (b"", "bad_header"),
        (b"HELLO\n", "bad_header"),
        (b"SCANNER-COLLECT 3\n[end]\n", "bad_header"),
        (b"SCANNER-COLLECT 2\n[end]\n", "missing_section"),
        (_hdr(GOOD_PKG)[:-6], "truncated_no_end"),  # [end] kesilmis
        (_hdr(GOOD_PKG) + b"extra\n", "data_after_end"),
        (_hdr(GOOD_PKG).replace(b"[kernel]", b"[evil]"), "bad_section"),
        (_hdr(GOOD_PKG + GOOD_PKG), "bad_section"),  # tekrarlanan bolum
        (_hdr(GOOD_PKG.replace("bash", "ba\x00sh")), "nul_byte"),
        (_hdr(GOOD_PKG).replace(b"5.2-1\tamd64", b"5.2-1\tam\x07d64"), "control_chars"),
        (_hdr(GOOD_PKG.replace("bash", "b" * 3000)), "line_too_long"),
        (b"\xff\xfe" + _hdr(GOOD_PKG), "not_utf8"),
        (_hdr(""), "no_package_section"),
        (_hdr("[packages-dpkg]\n"), "no_packages"),
        (_hdr(GOOD_PKG).replace(b"[kernel]\n6.1.0-18-amd64\n", b"[kernel]\n"), "bad_kernel"),
        (_hdr(GOOD_PKG).replace(b"[kernel]\n6.1.0-18-amd64\n", b"[kernel]\na\nb\n"), "bad_kernel"),
        (_hdr(GOOD_PKG).replace(b"ID=debian", b"ID=De bian"), "os_not_detected"),
        (_hdr(GOOD_PKG).replace(b"VERSION_ID=\"12\"\n", b""), "os_not_detected"),
        (b"SCANNER-COLLECT 1\n[kernel]\nx\n" + GOOD_PKG.encode() + b"[end]\n", "missing_section"),
        (b"x" * (9 * 1024 * 1024), "output_too_large"),
        (b"SCANNER-COLLECT 1\nsurprise\n[end]\n", "data_before_section"),
    ],
)
def test_poisoned_or_malformed_output_is_rejected(raw, reason):
    with pytest.raises(CollectorError) as e:
        parse_collector_output(raw)
    assert reason in str(e.value)


def test_too_many_invalid_lines_rejects_whole_output():
    bad = "".join(f"bad pkg {i}\tx\n" for i in range(30))
    with pytest.raises(CollectorError, match="too_many_invalid_lines"):
        parse_collector_output(_hdr(GOOD_PKG + bad))


def test_few_invalid_lines_are_dropped_and_counted():
    s = parse_collector_output(_hdr(GOOD_PKG + "evil;name\t1\tamd64\tx\t1\tii \tm\n"))
    assert len(s.packages) == 1 and s.invalid_lines == 1


def test_not_installed_dpkg_rows_are_skipped_without_counting_invalid():
    s = parse_collector_output(_hdr(GOOD_PKG + "old\t1\tamd64\told\t1\trc \tm\n"))
    assert [p.name for p in s.packages] == ["bash"] and s.invalid_lines == 0


def test_untrusted_free_text_is_sanitized():
    s = parse_collector_output(_hdr("[packages-dpkg]\nbash\t5.2-1\tamd64\tbash\t5.2-1\tii \t" + "M" * 500 + "\n"))
    assert len(s.packages[0].vendor) == 200


# --- kernel filtresi ---------------------------------------------------------------------------

def _snap(fmt, kernel, names):
    pk = []
    for n, v, r, a in names:
        pk.append(HostPackage(name=n, version=v, arch=a, src_name=n, src_version=v, release=r))
    return HostSnapshot("debian" if fmt == "dpkg" else "rhel", "12", "", kernel, fmt, pk)


def test_deb_old_kernels_are_ignored_running_kept_meta_kept():
    s = _snap("dpkg", "6.1.0-18-amd64", [
        ("linux-image-6.1.0-18-amd64", "6.1.76-1", "", "amd64"), ("linux-image-6.1.0-17-amd64", "6.1.69-1", "", "amd64"),
        ("linux-headers-6.1.0-17-amd64", "6.1.69-1", "", "amd64"), ("linux-image-amd64", "6.1.76-1", "", "amd64"),
        ("linux-libc-dev", "6.1.76-1", "", "amd64"), ("bash", "5.2", "", "amd64"),
    ])
    kept, ignored = filter_kernel_packages(s)
    assert ignored == 2 and {p.name for p in kept} == {"linux-image-6.1.0-18-amd64", "linux-image-amd64", "linux-libc-dev", "bash"}


def test_rpm_old_kernels_ignored_by_version_release_arch():
    s = _snap("rpm", "5.14.0-362.8.1.el9_3.x86_64", [
        ("kernel-core", "5.14.0", "362.8.1.el9_3", "x86_64"), ("kernel-core", "5.14.0", "284.11.1.el9_2", "x86_64"),
        ("kernel-modules", "5.14.0", "284.11.1.el9_2", "x86_64"), ("kernel-headers", "5.14.0", "284.11.1.el9_2", "x86_64"),
        ("glibc", "2.34", "83.el9", "x86_64"),
    ])
    kept, ignored = filter_kernel_packages(s)
    assert ignored == 2 and sorted(p.name for p in kept) == ["glibc", "kernel-core", "kernel-headers"]
    assert next(p for p in kept if p.name == "kernel-core").release == "362.8.1.el9_3"


# --- 3. parti siniflama ------------------------------------------------------------------------

@pytest.mark.parametrize(
    "fmt,name,version,vendor,expected",
    [
        ("dpkg", "docker-ce", "5:26.1.3-1~debian.12~bookworm", "Docker <support@docker.com>", (True, "known_third_party_name")),
        ("dpkg", "containerd.io", "1.6.31-1", "Docker", (True, "known_third_party_name")),
        ("dpkg", "nginx", "1.24.0-1~bookworm", "Sergey <nginx-packaging@f5.com>", (True, "third_party_version_suffix")),
        ("dpkg", "postgresql-16", "16.1-1.pgdg120+1", "Debian PostgreSQL Maintainers <team+postgresql@tracker.debian.org>", (True, "third_party_version_suffix")),
        ("dpkg", "nodejs", "20.11.0-1nodesource1", "Ivan <ivan@nodesource.com>", (True, "third_party_version_suffix")),
        ("dpkg", "mongodb-org-server", "7.0.5", "MongoDB Inc. <packaging@mongodb.com>", (True, "known_third_party_name")),
        ("dpkg", "tar", "1.30+dfsg-6+deb10u1", "Bdale Garbee <bdale@gag.com>", (False, "")),  # resmi paket, kisisel adresli bakimci
        ("dpkg", "bash", "5.2.15-2+b2", "Matthias <doko@debian.org>", (False, "")),
        ("dpkg", "openssl", "3.0.2-0ubuntu1.15", "Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>", (False, "")),
        ("rpm", "bash", "4.4.20-1.el8", "Red Hat, Inc.", (False, "")),
        ("rpm", "nginx", "1.24.0", "nginx inc.", (True, "non_distro_vendor")),
        ("rpm", "pkg", "1", "(none)", (False, "")),
        ("rpm", "something", "1", "", (False, "")),
    ],
)
def test_third_party_classification(fmt, name, version, vendor, expected):
    p = HostPackage(name=name, version=version, arch="amd64", src_name=name, src_version=version, vendor=vendor)
    assert classify_third_party(p, fmt) == expected


@pytest.mark.parametrize("runtime,packages,expected", [
    ("docker", ["containerd.io", "docker-ce"], None), ("none", ["bash"], None),
    ("none", ["containerd"], "containerd_without_docker"), ("docker", ["kubelet", "containerd.io"], "kubernetes_or_cri"),
    ("none", ["cri-o"], "kubernetes_or_cri"), ("podman", ["podman"], "podman_rootless_invisible"),
])
def test_containers_the_collector_cannot_list_are_reported(runtime, packages, expected):
    snap = SimpleNamespace(runtime=runtime, packages=[SimpleNamespace(name=n) for n in packages])
    assert unsupported_runtime_reason(snap) == expected
