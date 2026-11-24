"""R4: lockfile'siz manifest'lerden surum KISITI cikarma (saf, stdlib).

Cozulmus surum DEGIL kisit uretir (package.json `^4.17.0`, requirements.txt
`Django>=2.0,<3`). Bu veri ASLA 'dogrulanmis bulgu' uretmez: aralik
kesisimiyle en fazla 'POSSIBLY_AFFECTED' (Needs Review) cikar
(bkz. orchestrator/manifest_match.py).

Girdi guvenilmeyen repo icerigidir: boyut/uzunluk sinirli, kisit dizgesi
katı bir beyaz liste regex'inden gecer (sonra univers'e verilir).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import List, Optional, Tuple

MAX_MANIFEST_BYTES = 1024 * 1024
MAX_DEPS_PER_MANIFEST = 2000
MAX_CONSTRAINT_LEN = 200
MAX_NAME_LEN = 214  # npm ust siniri

ECOSYSTEM_NPM = "npm"
ECOSYSTEM_PYPI = "PyPI"

# npm: dist-tag ('latest','next'), URL, git, file:, workspace:, npm: alias vb. KISIT DEGILDIR.
_NPM_RANGE_RE = re.compile(r"^[\s\^~<>=*xX0-9a-zA-Z.\-+|,]*$")
_NPM_HAS_VERSION_RE = re.compile(r"\d|^\s*[*xX]?\s*$")
_PY_NAME_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$")
_PY_SPEC_RE = re.compile(r"^[\s<>=!~0-9a-zA-Z.*+,\-_]*$")


@dataclass(frozen=True)
class ManifestDep:
    ecosystem: str
    name: str
    constraint: str  # '*' = herhangi bir surum
    scope: str = "unknown"


def parse_package_json(content: bytes) -> Tuple[List[ManifestDep], List[str]]:
    """Donen: (kisitlar, atlananlar). Atlananlar kisit olmayan sartnameler
    (git/URL/dist-tag/workspace) -- Coverage'da gorunur kilinir, sessiz kalmaz."""
    if len(content) > MAX_MANIFEST_BYTES:
        return [], ["manifest_too_large"]
    try:
        data = json.loads(content.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        return [], ["manifest_unparsable"]
    if not isinstance(data, dict):
        return [], ["manifest_unparsable"]
    deps: List[ManifestDep] = []
    skipped: List[str] = []
    for section, scope in (("dependencies", "prod"), ("devDependencies", "dev"), ("optionalDependencies", "optional")):
        block = data.get(section)
        if not isinstance(block, dict):
            continue
        for name, spec in block.items():
            if len(deps) >= MAX_DEPS_PER_MANIFEST:
                skipped.append("too_many_dependencies")
                break
            if not isinstance(name, str) or not isinstance(spec, str) or not name or len(name) > MAX_NAME_LEN:
                continue
            spec = spec.strip()
            if len(spec) > MAX_CONSTRAINT_LEN or not _NPM_RANGE_RE.match(spec) or not _NPM_HAS_VERSION_RE.search(spec):
                skipped.append(f"{name}: {spec[:80]}")
                continue
            deps.append(ManifestDep(ECOSYSTEM_NPM, name, spec or "*", scope))
    return deps, skipped


def _normalize_pep440_spec(spec: str) -> Optional[str]:
    """univers'in desteklemedigi iki YAYGIN bicimi ceviri: `~=X.Y.Z` ve `==X.*`.
    Baska desteklenmeyen bicim -> None (kesisim 'unknown' -> Needs Review)."""
    parts = [p.strip() for p in spec.split(",") if p.strip()]
    out: List[str] = []
    for p in parts:
        m = re.match(r"^~=\s*(\d+(?:\.\d+)*)$", p)
        if m:
            segs = m.group(1).split(".")
            if len(segs) < 2:
                return None
            upper = segs[:-1]
            upper[-1] = str(int(upper[-1]) + 1)
            out += [f">={m.group(1)}", f"<{'.'.join(upper)}"]
            continue
        m = re.match(r"^==\s*(\d+(?:\.\d+)*)\.\*$", p)
        if m:
            segs = m.group(1).split(".")
            upper = segs[:]
            upper[-1] = str(int(upper[-1]) + 1)
            out += [f">={m.group(1)}", f"<{'.'.join(upper)}"]
            continue
        out.append(p)
    return ",".join(out)


def parse_requirements_unpinned(content: bytes) -> List[ManifestDep]:
    """requirements.txt'te `==` ile SABITLENMEMIS satirlar (sabitlenmisler Hat A'da
    Trivy envanteri + OSV eslestirmesiyle zaten ele alinir)."""
    if len(content) > MAX_MANIFEST_BYTES:
        return []
    deps: List[ManifestDep] = []
    for raw in content.decode("utf-8", errors="replace").splitlines():
        line = raw.split("#", 1)[0].split(";", 1)[0].strip()  # ortam isaretleyicisi ('; python_version<..') atilir
        if not line or line.startswith("-") or "://" in line or line.startswith(("git+", ".", "/")):
            continue
        m = _PY_NAME_RE.match(line)
        if not m:
            continue
        name, spec = m.group(1), m.group(3).strip()
        if re.match(r"^===?\s*[^\s,*]+$", spec) and "*" not in spec:
            continue  # tam sabitlenmis: Hat A kapsar
        if not spec:
            constraint = "*"
        else:
            if not _PY_SPEC_RE.match(spec) or len(spec) > MAX_CONSTRAINT_LEN:
                continue
            norm = _normalize_pep440_spec(spec)
            constraint = norm if norm is not None else spec
        if len(name) <= MAX_NAME_LEN and len(deps) < MAX_DEPS_PER_MANIFEST:
            deps.append(ManifestDep(ECOSYSTEM_PYPI, name, constraint, "prod"))
    return deps
