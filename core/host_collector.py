"""V3-3 S2/S3/S4: sunucu toplayici (deploy/host-collector/scanner-collect) ciktisinin KATI ayristirilmasi,
kernel gurultu filtresi, 3. parti paket siniflamasi ve Trivy icin CycloneDX SBOM uretimi. SAF fonksiyonlar.

Girdi (host ciktisi) GUVENILMEYEN metindir: boyut/satir/alan limiti, beyaz liste regex, kontrol karakteri
reddi. Sema bozuksa (baslik/bolum/[end] eksik, cok sayida gecersiz satir) tum cikti REDDEDILIR
(CollectorError) -> tarama PARTIAL olur ve hicbir bulgu kapanmaz. Ham rpmdb/dpkg ikilisi HIC ayristirilmaz;
yalniz toplayicinin urettigi duz metin okunur.

Dogrulanan SBOM bicimi (V3-0 spike, imaj ground-truth'una birebir): Debian/Ubuntu icin SrcName/SrcVersion
ZORUNLU (yoksa %94 kayip); RHEL icin SrcName/SrcVersion/SrcRelease + Epoch. RHEL dogrulugu gercek RHEL
VM'inde olculmedi (docs/ASSUMPTIONS.md #15)."""

from __future__ import annotations

import json
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

SCHEMA_HEADER = "SCANNER-COLLECT 1"
MAX_OUTPUT_BYTES = 8 * 1024 * 1024
MAX_LINE_BYTES = 2048
MAX_PACKAGES = 20_000
MAX_INVALID_LINES = 25  # bundan fazla gecersiz paket satiri = cikti guvenilmez

_SECTIONS = ("os-release", "kernel", "packages-dpkg", "packages-rpm", "end")

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._\-]{0,199}$")
_VERSION_RE = re.compile(r"^[A-Za-z0-9.+~:_\-]{1,200}$")
_ARCH_RE = re.compile(r"^[A-Za-z0-9_\-]{1,30}$")
_OS_ID_RE = re.compile(r"^[a-z0-9._\-]{1,40}$")
_OS_VERSION_RE = re.compile(r"^[0-9A-Za-z._\-]{1,30}$")
_KERNEL_RE = re.compile(r"^[0-9A-Za-z._+\-~]{1,100}$")
_CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")

# os-release ID -> Trivy OS turu. YALNIZ spike'ta DOGRULANANLAR; digerleri NOT_ASSESSED (os_unsupported).
SUPPORTED_OS = {"debian": "debian", "ubuntu": "ubuntu", "rhel": "redhat"}


class CollectorError(ValueError):
    pass


@dataclass
class HostPackage:
    name: str
    version: str  # dpkg: epoch dahil tam surum; rpm: ver (release ayri)
    arch: str
    src_name: str
    src_version: str
    release: str = ""  # yalniz rpm
    epoch: str = ""  # yalniz rpm ('' = yok/0)
    src_release: str = ""  # yalniz rpm
    vendor: str = ""  # dpkg: Maintainer; rpm: Vendor (serbest metin, <=200)
    third_party: bool = False
    third_party_reason: str = ""


@dataclass
class HostSnapshot:
    os_id: str
    os_version_id: str
    os_pretty: str
    kernel: str
    pkg_format: str  # 'dpkg' | 'rpm'
    packages: List[HostPackage] = field(default_factory=list)
    invalid_lines: int = 0


def _clean_text(value: str, limit: int = 200) -> str:
    return _CTRL_RE.sub("", value).strip()[:limit]


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def parse_collector_output(raw: bytes) -> HostSnapshot:
    if len(raw) > MAX_OUTPUT_BYTES:
        raise CollectorError("output_too_large")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CollectorError("not_utf8") from exc
    if "\x00" in text:
        raise CollectorError("nul_byte")
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    if not lines or lines[0] != SCHEMA_HEADER:
        raise CollectorError("bad_header")

    section: Optional[str] = None
    seen: List[str] = []
    os_kv: Dict[str, str] = {}
    kernel_lines: List[str] = []
    pkg_lines: List[str] = []
    fmt = ""
    ended = False
    for line in lines[1:]:
        if ended:
            raise CollectorError("data_after_end")
        if len(line.encode("utf-8")) > MAX_LINE_BYTES:
            raise CollectorError("line_too_long")
        if line.startswith("[") and line.endswith("]"):
            name = line[1:-1]
            if name not in _SECTIONS or name in seen:
                raise CollectorError(f"bad_section:{name[:30]}")
            seen.append(name)
            section = name
            if name.startswith("packages-"):
                fmt = name.split("-", 1)[1]
            if name == "end":
                ended = True
            continue
        if _CTRL_RE.sub("", line.replace("\t", "")) != line.replace("\t", ""):
            raise CollectorError("control_chars")
        if section == "os-release":
            key, sep, value = line.partition("=")
            if sep and key in ("ID", "ID_LIKE", "VERSION_ID", "VERSION_CODENAME", "PRETTY_NAME"):
                os_kv[key] = _unquote(value)
        elif section == "kernel":
            kernel_lines.append(line.strip())
        elif section in ("packages-dpkg", "packages-rpm"):
            if line.strip():
                pkg_lines.append(line)
        elif section is None and line.strip():
            raise CollectorError("data_before_section")
    if not ended:
        raise CollectorError("truncated_no_end")
    for required in ("os-release", "kernel"):
        if required not in seen:
            raise CollectorError(f"missing_section:{required}")
    if not fmt:
        raise CollectorError("no_package_section")

    os_id, os_version = os_kv.get("ID", "").lower(), os_kv.get("VERSION_ID", "")
    if not _OS_ID_RE.match(os_id) or not _OS_VERSION_RE.match(os_version):
        raise CollectorError("os_not_detected")
    if len(kernel_lines) != 1 or not _KERNEL_RE.match(kernel_lines[0]):
        raise CollectorError("bad_kernel")
    if len(pkg_lines) > MAX_PACKAGES:
        raise CollectorError("too_many_packages")

    snap = HostSnapshot(os_id=os_id, os_version_id=os_version, os_pretty=_clean_text(os_kv.get("PRETTY_NAME", ""), 100),
                        kernel=kernel_lines[0], pkg_format=fmt)
    for line in pkg_lines:
        pkg = _parse_dpkg_line(line) if fmt == "dpkg" else _parse_rpm_line(line)
        if pkg is _NOT_INSTALLED:
            continue
        if pkg is None:
            snap.invalid_lines += 1
            if snap.invalid_lines > MAX_INVALID_LINES:
                raise CollectorError("too_many_invalid_lines")
            continue
        snap.packages.append(pkg)
    if not snap.packages:
        raise CollectorError("no_packages")
    return snap


_NOT_INSTALLED = object()


def _parse_dpkg_line(line: str):
    parts = line.split("\t")
    if len(parts) != 7:
        return None
    name, version, arch, src_name, src_version, status, maintainer = parts
    if not status.startswith(("ii", "hi")):
        return _NOT_INSTALLED  # kurulu degil (rc/un/...): atlanir, GECERSIZ sayilmaz
    src_name = src_name or name
    src_version = src_version or version
    if not (_NAME_RE.match(name) and _VERSION_RE.match(version) and _ARCH_RE.match(arch)
            and _NAME_RE.match(src_name) and _VERSION_RE.match(src_version)):
        return None
    return HostPackage(name=name, version=version, arch=arch, src_name=src_name, src_version=src_version, vendor=_clean_text(maintainer))


_RPM_SRC_RE = re.compile(r"^(.+)-([^-]+)-([^-]+)\.src\.rpm$")


def _parse_rpm_line(line: str) -> Optional[HostPackage]:
    parts = line.split("\t")
    if len(parts) != 7:
        return None
    name, epoch, version, release, arch, srpm, vendor = parts
    if name == "gpg-pubkey":
        return None  # sahte paket (anahtar kaydi)
    epoch = "" if epoch in ("0", "(none)", "") else epoch
    m = _RPM_SRC_RE.match(srpm)
    src_name, src_version, src_release = m.groups() if m else (name, version, release)
    if not (_NAME_RE.match(name) and _VERSION_RE.match(version) and _VERSION_RE.match(release) and _ARCH_RE.match(arch)
            and (epoch == "" or epoch.isdigit()) and _NAME_RE.match(src_name) and _VERSION_RE.match(src_version)
            and _VERSION_RE.match(src_release)):
        return None
    return HostPackage(name=name, version=version, arch=arch, src_name=src_name, src_version=src_version, release=release,
                       epoch=epoch, src_release=src_release, vendor=_clean_text(vendor))


# --- kernel gurultusu (S4) ---------------------------------------------------------------------

_DEB_KERNEL_RE = re.compile(r"^linux-(?:image|headers|modules|modules-extra|tools|buildinfo|kbuild)-(?:unsigned-)?(\d.*)$")
_RPM_INSTALLONLY = {
    "kernel", "kernel-core", "kernel-modules", "kernel-modules-core", "kernel-modules-extra", "kernel-devel", "kernel-debug",
    "kernel-debug-core", "kernel-debug-modules", "kernel-debug-devel", "kernel-uek", "kernel-uek-core",
}


def filter_kernel_packages(snap: HostSnapshot) -> Tuple[List[HostPackage], int]:
    """Calisan kernel disindaki ESKI kernel paketlerini (gurultu) cikarir. Donen: (kalanlar, atilan_sayisi).
    dpkg: ad icindeki surum == `uname -r`; rpm: `ver-rel.arch` == `uname -r`. Meta paketler (linux-image-amd64) korunur."""
    kept: List[HostPackage] = []
    ignored = 0
    for p in snap.packages:
        if snap.pkg_format == "dpkg":
            m = _DEB_KERNEL_RE.match(p.name)
            if m and m.group(1) != snap.kernel:
                ignored += 1
                continue
        elif p.name in _RPM_INSTALLONLY and f"{p.version}-{p.release}.{p.arch}" != snap.kernel:
            ignored += 1
            continue
        kept.append(p)
    return kept, ignored


# --- 3. parti paket siniflamasi (S4b) -----------------------------------------------------------

_DEB_THIRD_PARTY_VERSION_RE = re.compile(r"(pgdg|nodesource|~(?:stretch|buster|bullseye|bookworm|trixie|xenial|bionic|focal|jammy|noble)$|\.(?:debian|ubuntu)\.\d+~)", re.IGNORECASE)
# Ad on ekleri (3. parti depolarin ana paketleri). Gercek Debian 10 ciktisinda 0/84 yanlis pozitif.
_THIRD_PARTY_NAME_PREFIXES = ("mongodb-org", "mongodb-mongosh", "mongodb-database-tools", "google-chrome", "elasticsearch", "kibana", "grafana")
_THIRD_PARTY_NAMES = {
    "docker-ce", "docker-ce-cli", "docker-ce-rootless-extras", "docker-compose-plugin", "docker-buildx-plugin",
    "containerd.io", "docker-scan-plugin",
}
_RPM_OFFICIAL_VENDORS = (
    "red hat, inc.", "centos", "rocky enterprise software foundation", "almalinux", "fedora project", "oracle america, inc.",
)


def classify_third_party(pkg: HostPackage, pkg_format: str) -> Tuple[bool, str]:
    """(3. parti mi, neden). Heuristiktir; gercek host'larda DOGRULANMADI (ASSUMPTIONS #17). 3. parti paketler
    vendor DB'de karsiligi olmadigi icin SBOM'a GIRMEZ ve Coverage'da NOT_ASSESSED listelenir."""
    if pkg.name in _THIRD_PARTY_NAMES or pkg.name.startswith(_THIRD_PARTY_NAME_PREFIXES):
        return True, "known_third_party_name"
    if pkg_format == "dpkg":
        # NOT: Maintainer alani ALAN ADIYLA siniflama DENENDI ve REDDEDILDI: gercek Debian 10'da 84 paketin 10'u
        # (tar, gzip, e2fsprogs... resmi paketler kisisel adresli bakimcilarla) yanlis isaretlendi.
        if _DEB_THIRD_PARTY_VERSION_RE.search(pkg.version):
            return True, "third_party_version_suffix"
        return False, ""
    vendor = pkg.vendor.lower()
    if vendor and vendor != "(none)" and not any(vendor.startswith(v) for v in _RPM_OFFICIAL_VENDORS):
        return True, "non_distro_vendor"
    return False, ""


def mark_third_party(snap: HostSnapshot) -> None:
    for p in snap.packages:
        p.third_party, p.third_party_reason = classify_third_party(p, snap.pkg_format)


# --- SBOM ----------------------------------------------------------------------------------------


def _prop(name: str, value: str) -> Dict[str, str]:
    return {"name": f"aquasecurity:trivy:{name}", "value": value}


def _q(s: str) -> str:
    return urllib.parse.quote(s, safe="")


def trivy_os_for(snap: HostSnapshot) -> Optional[str]:
    return SUPPORTED_OS.get(snap.os_id)


def build_host_sbom(snap: HostSnapshot, packages: List[HostPackage]) -> bytes:
    """`packages` = kernel-filtreli, 3. parti HARIC liste. Desteklenmeyen OS -> CollectorError('os_unsupported')."""
    trivy_type = trivy_os_for(snap)
    if trivy_type is None:
        raise CollectorError("os_unsupported")
    # Debian yalniz major ile eslesir (V3-0); Ubuntu 'YY.MM'; RHEL 'major.minor' verilir, Trivy major'u kullanir.
    os_version = snap.os_version_id.split(".")[0] if trivy_type == "debian" else snap.os_version_id
    comps: List[Dict] = [{
        "bom-ref": "os", "type": "operating-system", "name": trivy_type, "version": os_version,
        "properties": [_prop("Class", "os-pkgs"), _prop("Type", trivy_type)],
    }]
    for p in packages:
        if trivy_type in ("debian", "ubuntu"):
            purl = f"pkg:deb/{trivy_type}/{_q(p.name)}@{_q(p.version)}?arch={p.arch}&distro={trivy_type}-{os_version}"
            props = [_prop("PkgID", f"{p.name}@{p.version}"), _prop("PkgType", trivy_type),
                     _prop("SrcName", p.src_name), _prop("SrcVersion", p.src_version)]
            comps.append({"bom-ref": purl, "type": "library", "name": p.name, "version": p.version, "purl": purl, "properties": props})
        else:  # redhat
            version = f"{p.version}-{p.release}"
            epoch = f"&epoch={p.epoch}" if p.epoch else ""
            purl = f"pkg:rpm/redhat/{_q(p.name)}@{_q(version)}?arch={p.arch}&distro=redhat-{os_version}{epoch}"
            props = [_prop("Arch", p.arch), _prop("PkgID", f"{p.name}@{version}.{p.arch}"), _prop("PkgType", "redhat"),
                     _prop("SrcName", p.src_name), _prop("SrcVersion", p.src_version), _prop("SrcRelease", p.src_release)]
            if p.epoch:
                props += [_prop("Epoch", p.epoch), _prop("SrcEpoch", p.epoch)]
            comps.append({"bom-ref": purl, "type": "library", "name": p.name, "version": version, "purl": purl, "properties": props})
    return json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": comps}, separators=(",", ":")).encode("utf-8")
