"""R5 kor nokta envanteri -- YALNIZ RAPORLAMA (Coverage paneli).

Saf fonksiyonlar (ag/DB yok): repo agaci (tree) ve (degisen) lockfile
iceriginden "tarayicinin gormedigi/yarim gordugu" alanlari siniflandirir.
Hicbir sey bulguya donusmez; amac "bir sey kacmasin" hedefinin KACABILECEK
yerlerini gorunur kilmaktir (V3 gorev belgesi 1: "kacabilecek yerleri olcmek
ve Coverage'da gorunur kilmak zorundasin").

Kategoriler:
  vendored                 -- vendor/, third_party/, node_modules/ ... altinda commit'lenmis dosyalar
  minified                 -- *.min.js / *.min.css (kutuphane gomulu olabilir)
  submodule                -- git submodule (tree'de mode 160000): icerigi bu repoda taranmaz
  unrecognized_manifest    -- taninmayan manifest/lockfile turleri (Package.swift, pom.xml, ...)
  manifest_without_lockfile-- ayni dizinde lockfile'i olmayan manifest (R4 adayi)
  git_url_dependency       -- registry disi (git/URL/yerel) bagimlilik: advisory eslesmesi YAPILAMAZ
  unpinned_requirement     -- requirements.txt'te surumu sabitlenmemis satir
Her kategori: {"count": N, "samples": [en fazla SAMPLE_LIMIT yol/ifade]}.
Ornekler repo icerigidir = GUVENILMEYEN metin (UI'da otomatik escape edilir).
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Set

SAMPLE_LIMIT = 10
SAMPLE_MAX_CHARS = 200

_VENDOR_DIR_RE = re.compile(r"(^|/)(vendor|third_party|third-party|thirdparty|node_modules|bower_components|Pods)/")
_MINIFIED_RE = re.compile(r"\.min\.(js|css)$", re.IGNORECASE)

# Ekosistem sinyali tasiyan ama Hat A/B'nin TANIMADIGI manifest/lockfile'lar.
UNRECOGNIZED_MANIFEST_BASENAMES = {
    "pom.xml", "build.gradle", "build.gradle.kts", "build.sbt", "packages.config", "Package.swift",
    "Package.resolved", "Podfile", "Podfile.lock", "pubspec.yaml", "pubspec.lock", "mix.exs", "mix.lock",
    "conanfile.txt", "conanfile.py", "deno.lock", "bun.lockb", "bun.lock", "pdm.lock", "pylock.toml",
    "setup.py", "setup.cfg", "environment.yml", "Dockerfile.lock", "go.work", "renv.lock", "cabal.project.freeze",
    "stack.yaml.lock", "gradle.properties",
}
_UNRECOGNIZED_PATTERNS = (re.compile(r"^requirements[-_].+\.txt$"), re.compile(r".+\.(csproj|vbproj|fsproj)$"))

# manifest basename -> o manifestin "kilitli" sayildigi lockfile basename'leri
MANIFEST_LOCKFILES = {
    "package.json": {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json", "bun.lockb", "bun.lock"},
    "Cargo.toml": {"Cargo.lock"},
    "composer.json": {"composer.lock"},
    "Gemfile": {"Gemfile.lock"},
    "Pipfile": {"Pipfile.lock"},
    "pyproject.toml": {"poetry.lock", "uv.lock", "pdm.lock", "Pipfile.lock", "requirements.txt"},
    "go.mod": {"go.mod"},  # go.mod'un kendisi kilit dosyasi (kendini kapsar)
}

_NON_REGISTRY_RE = re.compile(
    r"(git\+(https?|ssh|git)://|git://|github:|gitlab:|bitbucket:|git@[\w.-]+:|\"file:|\"link:|\bfile:\.{0,2}/)",
    re.IGNORECASE,
)
_REQ_PIN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*(\[[^\]]*\])?\s*===?\s*[^\s;#]+")
_REQ_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*")


def _add(bucket: Dict[str, Any], category: str, sample: str) -> None:
    entry = bucket.setdefault(category, {"count": 0, "samples": []})
    entry["count"] += 1
    if len(entry["samples"]) < SAMPLE_LIMIT:
        entry["samples"].append(sample[:SAMPLE_MAX_CHARS])


def add_blind_spot_sample(spots: Dict[str, Any], category: str, sample: str) -> None:
    _add(spots, category, sample)


def _dirname(path: str) -> str:
    return path.rsplit("/", 1)[0] if "/" in path else ""


def _basename(path: str) -> str:
    return path.rsplit("/", 1)[-1]


def classify_tree(tree_entries: Iterable[Dict[str, Any]], lockfile_paths: Iterable[str]) -> Dict[str, Any]:
    """Agac girdilerinden agac-tabanli kor noktalari cikarir."""
    spots: Dict[str, Any] = {}
    entries = list(tree_entries)
    dirs_with_lockfiles: Dict[str, Set[str]] = {}
    for e in entries:
        if e.get("type") == "blob":
            dirs_with_lockfiles.setdefault(_dirname(e.get("path") or ""), set()).add(_basename(e.get("path") or ""))
    handled = set(lockfile_paths)

    for e in entries:
        path = e.get("path") or ""
        if e.get("type") == "commit" or e.get("mode") == "160000":
            _add(spots, "submodule", path)
            continue
        if e.get("type") != "blob":
            continue
        base = _basename(path)
        if _VENDOR_DIR_RE.search(path):
            _add(spots, "vendored", path)
        if _MINIFIED_RE.search(base):
            _add(spots, "minified", path)
        if path not in handled and (
            base in UNRECOGNIZED_MANIFEST_BASENAMES or any(p.match(base) for p in _UNRECOGNIZED_PATTERNS)
        ):
            if not _VENDOR_DIR_RE.search(path):
                _add(spots, "unrecognized_manifest", path)
        lock_names = MANIFEST_LOCKFILES.get(base)
        if lock_names is not None and not _VENDOR_DIR_RE.search(path):
            siblings = dirs_with_lockfiles.get(_dirname(path), set())
            if base != "go.mod" and not (siblings & lock_names):
                _add(spots, "manifest_without_lockfile", path)
    return spots


def find_non_registry_dependencies(basename: str, content: bytes, limit: int = SAMPLE_LIMIT) -> List[str]:
    """Lockfile/manifest icinde git/URL/yerel bagimliliklari bulur (advisory
    eslestirmesi icin paket kimligi guvenilir degildir). Satir bazli, kisa ornek."""
    text = content.decode("utf-8", errors="replace")
    found: List[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if basename == "go.mod":
            # go.mod'da `replace` modulun kaynagini baska yere (yerel yol/fork) yonlendirir.
            hit = stripped.startswith("replace ") and "=>" in stripped
        else:
            hit = bool(_NON_REGISTRY_RE.search(line))
        if hit:
            found.append(stripped[:SAMPLE_MAX_CHARS])
            if len(found) >= limit * 5:
                break
    return found


def find_unpinned_requirements(content: bytes) -> List[str]:
    """requirements.txt'te `==` ile sabitlenmemis paket satirlari (Trivy/OSV
    bunlari envantere almaz; sessizce atlanir -- burada gorunur kilinir)."""
    out: List[str] = []
    for raw in content.decode("utf-8", errors="replace").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "http://", "https://", "git+")) or "://" in line:
            continue
        if _REQ_PIN_RE.match(line):
            continue
        if _REQ_NAME_RE.match(line):
            out.append(line[:SAMPLE_MAX_CHARS])
    return out


def merge_file_level_spots(spots: Dict[str, Any], file_entries: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    """Dosya bazli (extraction `files` girdilerine yazilan) git_url / unpinned
    sonuclarini toplam kor nokta sozlugune ekler."""
    for entry in file_entries:
        path = entry.get("path", "")
        for dep in entry.get("non_registry_deps", []) or []:
            _add(spots, "git_url_dependency", f"{path}: {dep}")
        for req in entry.get("unpinned_requirements", []) or []:
            _add(spots, "unpinned_requirement", f"{path}: {req}")
    return spots
