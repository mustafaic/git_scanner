"""Trivy adaptoru -- V3-1: SADECE ENVANTER (Hat A bosluk kapatma, B4).

Kapsam karari (kullanici onayi, V3-0 sonrasi): Trivy burada ikinci bir
ESLESTIRME motoru DEGIL; Hat A'nin kendi ayristiricilarinin tanimadigi
lockfile turleri (pnpm-lock.yaml, requirements.txt, uv.lock) icin
bilesen ENVANTERI uretir. Eslestirme OSV-Scanner'da kalir (bu dosya
turlerini zaten taniyor). Ikinci motor olarak eslestirme (R1) gercek repo
olcumu + onay sonrasi ayri karardir.

Dogrulanan bayraklar (docs/VERIFIED_FACTS.md, V3-0 + V3-1):
  --format cyclonedx --scanners ""  -> zafiyet DB'si GEREKMEZ, secret/misconfig
  tarayicisi CALISMAZ (bos tarayici listesi). --skip-db-update,
  --offline-scan, --disable-telemetry ag cagrisini/telemetriyi kapatir.

Girdi (repo dosyasi) ve Trivy ciktisi GUVENILMEYEN veridir: purl turleri
beyaz listeyle sinirlanir, alan uzunluklari kisitlanir.
"""

from __future__ import annotations

import json
import os
import subprocess
import urllib.parse
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

SCANNER_NAME = "trivy"

# purl tipi -> OSV ekosistem dizgesi (core.lockfile_parser sabitleriyle AYNI).
PURL_TYPE_TO_ECOSYSTEM = {
    "npm": "npm", "pypi": "PyPI", "golang": "Go", "cargo": "crates.io",
    "composer": "Packagist", "maven": "Maven", "nuget": "NuGet", "gem": "RubyGems",
}

MAX_NAME_LEN = 300
MAX_VERSION_LEN = 200
MAX_COMPONENTS = 200_000

# Her cagrida ZORUNLU: ag yok, telemetri yok, tarayici yok.
INVENTORY_FLAGS = [
    "--format", "cyclonedx", "--scanners", "",
    "--skip-db-update", "--skip-java-db-update", "--skip-check-update", "--skip-vex-repo-update",
    "--offline-scan", "--disable-telemetry", "--skip-version-check", "--no-progress",
    "--include-dev-deps",
]


@dataclass
class TrivyRunResult:
    exit_code: int
    stdout: bytes
    stderr: bytes


def run_inventory(binary_path: str, target_dir: str, cache_dir: str, timeout_seconds: int = 120) -> TrivyRunResult:
    """`target_dir` icindeki lockfile'lardan CycloneDX envanteri uretir."""
    env = dict(os.environ)
    env["TRIVY_CACHE_DIR"] = cache_dir
    try:
        proc = subprocess.run(
            [binary_path, "fs", *INVENTORY_FLAGS, "--cache-dir", cache_dir, "--quiet", target_dir],
            capture_output=True, timeout=timeout_seconds, env=env,
        )
    except subprocess.TimeoutExpired as exc:
        return TrivyRunResult(exit_code=-1, stdout=b"", stderr=str(exc).encode("utf-8"))
    return TrivyRunResult(exit_code=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)


def _ecosystem_and_name(purl: str) -> Optional[tuple]:
    if not purl.startswith("pkg:"):
        return None
    body = purl[4:].split("?", 1)[0].split("#", 1)[0]
    type_, _, rest = body.partition("/")
    ecosystem = PURL_TYPE_TO_ECOSYSTEM.get(type_.lower())
    if ecosystem is None or not rest:
        return None
    path = rest.rsplit("@", 1)[0]
    segments = [urllib.parse.unquote(p) for p in path.split("/")]
    if ecosystem == "Maven" and len(segments) >= 2:
        return ecosystem, f"{segments[0]}:{segments[-1]}"
    if ecosystem in ("npm", "Go", "Packagist"):
        return ecosystem, "/".join(segments)
    return ecosystem, segments[-1]


def parse_inventory(raw_stdout: bytes) -> List[Dict[str, Any]]:
    """CycloneDX -> lockfile_parse is'inin dondurdugu bilesen sozlugu listesi
    ({ecosystem,name,version,scope,relation,purl}). Taninmayan purl tipleri
    ve gecersiz kayitlar SESSIZCE atilir (sayilari cagirana donmez; bu bir
    ENVANTER kaynagidir, eksik tur Coverage'da zaten gorunur)."""
    try:
        doc = json.loads(raw_stdout.decode("utf-8")) if raw_stdout.strip() else {}
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Trivy ciktisi parse edilemedi: {exc}") from exc
    if not isinstance(doc, dict):
        raise ValueError("Trivy ciktisi beklenen bicimde degil")
    out: List[Dict[str, Any]] = []
    seen = set()
    for comp in doc.get("components", []) or []:
        if not isinstance(comp, dict) or comp.get("type") != "library":
            continue
        purl, version = comp.get("purl"), comp.get("version")
        if not isinstance(purl, str) or not isinstance(version, str) or not version:
            continue
        parsed = _ecosystem_and_name(purl)
        if parsed is None:
            continue
        ecosystem, name = parsed
        if not name or len(name) > MAX_NAME_LEN or len(version) > MAX_VERSION_LEN:
            continue
        key = (ecosystem, name, version)
        if key in seen:
            continue
        seen.add(key)
        out.append({"ecosystem": ecosystem, "name": name, "version": version, "scope": "unknown",
                    "relation": "unknown", "purl": purl[:500]})
        if len(out) >= MAX_COMPONENTS:
            break
    return out
