"""D3: imaj edinimi -- `crane` (daemon'suz, tek statik ikili; docs/VERIFIED_FACTS.md V3-0 #7).
SADECE orchestrator'da calisir (internet erisimi yalniz burada); registry kimlik
bilgisi (pull-only) yalniz bu surecte `DOCKER_CONFIG` dizininden okunur ve ASLA
loglanmaz/worker'a gecmez.

Guvenlik (THREAT_MODEL D6):
  * Referans repo icerigindendir = GUVENILMEYEN: `normalize_image_reference` ile
    dogrulanir; arguman listesi (shell YOK), '--' ayirici, '-' ile baslayan ref imkansiz.
  * SSRF/rastgele alan adi: yalnizca ALLOWLIST'teki registry'lere baglanilir
    (varsayilan yalniz docker.io; ops genisletir). Listede olmayan -> NOT_ASSESSED
    (`registry_not_allowed`), hic ag cagrisi yapilmaz. IP-literal/localhost ancak
    acikca allowlist'e yazilirsa.
  * Imaj bombasi: cekimden ONCE manifestten toplam sikistirilmis boyut + katman sayisi
    kontrol edilir; limit asilirsa CEKILMEZ.
  * Gecici baglanti sifirlamalarina karsi retry + ustel bekleme (VERIFIED_FACTS #8).
"""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from core.image_refs_parser import NormalizedRef, normalize_image_reference
from orchestrator.fsperm import make_world_readable

LOG = logging.getLogger(__name__)

CRANE_BINARY = os.environ.get("CRANE_BINARY", "/usr/local/bin/crane")

# Hata siniflari (images.not_assessed_reason / repo_image_refs.resolve_error)
ERR_NOT_ALLOWED = "registry_not_allowed"
ERR_NOT_FOUND = "not_found"
ERR_UNAUTHORIZED = "unauthorized"
ERR_TRANSIENT = "transient"
ERR_TOO_LARGE = "too_large"
ERR_TOO_MANY_LAYERS = "too_many_layers"
ERR_PLATFORM = "platform_not_found"
ERR_BAD_MANIFEST = "bad_manifest"
ERR_INSUFFICIENT_DISK = "insufficient_disk"
ERR_RATE_LIMITED = "rate_limited"  # 429: HEMEN tekrar denenmez, deneme sayilmaz
DEFINITIVE_ERRORS = {ERR_NOT_ALLOWED, ERR_NOT_FOUND, ERR_UNAUTHORIZED, ERR_TOO_LARGE, ERR_TOO_MANY_LAYERS, ERR_PLATFORM, ERR_BAD_MANIFEST}

_INDEX_TYPES = {
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
}
_IMAGE_TYPES = {
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
}
_HEX64 = re.compile(r"^sha256:[a-f0-9]{64}$")
MAX_MANIFEST_BYTES = 4 * 1024 * 1024


class RegistryError(Exception):
    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}"[:300])
        self.code = code
        self.detail = detail[:300]


def parse_allowlist(value: str) -> List[str]:
    return [h.strip().lower() for h in (value or "").split(",") if h.strip()]


def registry_allowed(registry: str, allowlist: Sequence[str]) -> bool:
    host = registry.lower()
    if host == "index.docker.io":
        host = "docker.io"
    allowed = {("docker.io" if a.lower() == "index.docker.io" else a.lower()) for a in allowlist}
    return host in allowed


def _crane_env(docker_config_dir: Optional[str]) -> Dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "TMPDIR", "SSL_CERT_FILE", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY")}
    if docker_config_dir:
        env["DOCKER_CONFIG"] = docker_config_dir
    return env


_DIGEST_IN_TEXT = re.compile(r"sha256:[a-f0-9]{64}")


def _status_in(text: str, *codes: str) -> bool:
    """HTTP durum kodu AYRI bir sozcuk olarak (digest/port icindeki rakam dizisi sayilmaz)."""
    return any(re.search(rf"(?<![\w.:/-]){c}(?![\w.-])", text) for c in codes)


def _classify_stderr(stderr: str) -> str:
    s = _DIGEST_IN_TEXT.sub("", stderr.lower())
    if "toomanyrequests" in s or "too many requests" in s or _status_in(s, "429"):
        return ERR_RATE_LIMITED
    if "manifest_unknown" in s or "name_unknown" in s or "not found" in s or _status_in(s, "404"):
        return ERR_NOT_FOUND
    if "unauthorized" in s or "denied" in s or _status_in(s, "401", "403"):
        return ERR_UNAUTHORIZED
    return ERR_TRANSIENT


def _run_crane(args: List[str], docker_config_dir: Optional[str], timeout: int, retries: int = 3, sleeper=time.sleep) -> bytes:
    last = ""
    for attempt in range(retries):
        try:
            proc = subprocess.run([CRANE_BINARY, *args], capture_output=True, timeout=timeout, env=_crane_env(docker_config_dir))
        except subprocess.TimeoutExpired:
            last = "timeout"
            code = ERR_TRANSIENT
        except OSError as exc:
            raise RegistryError(ERR_TRANSIENT, f"crane_not_runnable: {exc}") from exc
        else:
            if proc.returncode == 0:
                return proc.stdout
            last = proc.stderr.decode("utf-8", errors="replace")[-300:]
            code = _classify_stderr(last)
        if code != ERR_TRANSIENT or attempt == retries - 1:
            raise RegistryError(code, last)
        sleeper(2 * (3 ** attempt))  # 2s, 6s
    raise RegistryError(ERR_TRANSIENT, last)


def _checked(ref: str, allowlist: Sequence[str]) -> "NormalizedRef":
    normalized = normalize_image_reference(ref)
    if normalized is None:
        raise RegistryError(ERR_BAD_MANIFEST, "invalid_reference")
    if not registry_allowed(normalized.registry, allowlist):
        raise RegistryError(ERR_NOT_ALLOWED, normalized.registry)
    return normalized


def _repo_base(ref: str, allowlist: Sequence[str]) -> str:
    """`registry/repository` (tag ve digest OLMADAN) -- crane'e her zaman `base@digest` gideriz."""
    n = _checked(ref, allowlist)
    return f"{n.registry}/{n.repository}"


def resolve_digest(ref: str, allowlist: Sequence[str], docker_config_dir: Optional[str] = None, timeout: int = 60) -> str:
    """Etiket -> digest (index/manifest digest'i; `docker pull` ile ayni kimlik).
    Digest ile sabitlenmis referans AG CAGRISI YAPMADAN aynen doner."""
    n = _checked(ref, allowlist)
    if n.digest:
        return n.digest
    out = _run_crane(["digest", "--", n.name], docker_config_dir, timeout).decode("utf-8", errors="replace").strip()
    if not _HEX64.match(out):
        raise RegistryError(ERR_BAD_MANIFEST, "unexpected_digest_output")
    return out


@dataclass
class ManifestInfo:
    layer_count: int
    total_bytes: int
    platform_digest: str  # '' = referans zaten tek platform manifesti (index degil)
    config_digest: str = ""


def evaluate_manifest(raw_manifest: bytes, fetch_child, platform: str, max_bytes: int, max_layers: int) -> ManifestInfo:
    """Saf degerlendirme: index ise platform manifestini `fetch_child(digest)` ile al, katman
    sayisi + toplam SIKISTIRILMIS boyutu hesapla; limiti asarsa RegistryError."""
    os_name, _, arch = platform.partition("/")

    def load(raw: bytes) -> Dict[str, Any]:
        if len(raw) > MAX_MANIFEST_BYTES:
            raise RegistryError(ERR_BAD_MANIFEST, "manifest_too_large")
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RegistryError(ERR_BAD_MANIFEST, "unparseable") from exc
        if not isinstance(doc, dict):
            raise RegistryError(ERR_BAD_MANIFEST, "not_object")
        return doc

    doc = load(raw_manifest)
    media = doc.get("mediaType") or ""
    platform_digest = ""
    if media in _INDEX_TYPES or "manifests" in doc:
        match = None
        for m in doc.get("manifests") or []:
            p = (m or {}).get("platform") or {}
            if p.get("os") == os_name and p.get("architecture") == arch and (m.get("mediaType") in _IMAGE_TYPES or not m.get("mediaType")):
                match = m
                break
        if match is None or not _HEX64.match(str(match.get("digest", ""))):
            raise RegistryError(ERR_PLATFORM, platform)
        platform_digest = match["digest"]
        doc = load(fetch_child(platform_digest))
    layers = doc.get("layers")
    if not isinstance(layers, list) or not layers:
        raise RegistryError(ERR_BAD_MANIFEST, "no_layers")
    if len(layers) > max_layers:
        raise RegistryError(ERR_TOO_MANY_LAYERS, str(len(layers)))
    total = 0
    for layer in layers:
        size = (layer or {}).get("size")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise RegistryError(ERR_BAD_MANIFEST, "bad_layer_size")
        total += size
    if total > max_bytes:
        raise RegistryError(ERR_TOO_LARGE, str(total))
    config = doc.get("config")
    config_digest = str(config.get("digest", "")) if isinstance(config, dict) else ""
    return ManifestInfo(
        layer_count=len(layers), total_bytes=total, platform_digest=platform_digest,
        config_digest=config_digest if _HEX64.match(config_digest) else "",
    )


def check_image_limits(
    repo_ref: str, digest: str, allowlist: Sequence[str], platform: str, max_bytes: int, max_layers: int,
    docker_config_dir: Optional[str] = None,
) -> ManifestInfo:
    """`repo_ref` = `registry/repo` (tag'siz). Manifest + (indexse) platform manifesti cekilir (kucuk JSON)."""
    base = _repo_base(repo_ref, allowlist)
    if not _HEX64.match(digest):
        raise RegistryError(ERR_BAD_MANIFEST, "bad_digest")
    raw = _run_crane(["manifest", "--", f"{base}@{digest}"], docker_config_dir, 60)

    def fetch_child(child_digest: str) -> bytes:
        return _run_crane(["manifest", "--", f"{base}@{child_digest}"], docker_config_dir, 60)

    return evaluate_manifest(raw, fetch_child, platform, max_bytes, max_layers)


def pull_oci_layout(
    repo_ref: str, digest: str, dest: Path, allowlist: Sequence[str], platform: str,
    docker_config_dir: Optional[str] = None, timeout: int = 900,
) -> None:
    """Digest ile OCI layout DIZINI cek. `dest` mevcut olmamali; hata halinde silinir."""
    base = _repo_base(repo_ref, allowlist)
    if not _HEX64.match(digest):
        raise RegistryError(ERR_BAD_MANIFEST, "bad_digest")
    if dest.exists():
        shutil.rmtree(dest, ignore_errors=True)
    try:
        _run_crane(["pull", "--format", "oci", "--platform", platform, "--", f"{base}@{digest}", str(dest)], docker_config_dir, timeout)
        if not (dest / "index.json").is_file():
            raise RegistryError(ERR_BAD_MANIFEST, "layout_missing_index")
        make_world_readable(dest)  # worker (UID 10001) salt-okunur mount'tan okuyacak
    except BaseException:
        shutil.rmtree(dest, ignore_errors=True)
        raise


def dir_size_bytes(path: Path) -> int:
    total = 0
    for root, _dirs, files in os.walk(path):
        for f in files:
            try:
                total += (Path(root) / f).stat().st_size
            except OSError:
                pass
    return total
