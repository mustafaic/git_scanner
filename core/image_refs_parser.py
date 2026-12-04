"""D1: Dockerfile*/compose*.yml icindeki imaj referanslarinin (FROM / image:)
cikarilmasi. SAF fonksiyonlar (DB/ag yok); girdi repo dosyasi = GUVENILMEYEN veri.

Kurallar:
  * Dockerfile: `FROM [--platform=..] <ref> [AS ad]`. Ilk FROM'dan ONCE tanimli
    `ARG ad[=varsayilan]` degerleri FROM'da kullanilabilir. Varsayilani olmayan
    degisken -> `unresolved` (UNRESOLVED_REF). Onceki bir asamanin adi
    (`FROM build`) ve `scratch` HARICI imaj degildir -> atlanir.
  * compose: SATIR TABANLI (YAML kutuphanesi yok: guvenilmeyen girdide YAML
    bombasi/anchor riski olmasin). Yalniz `services.<ad>.image` anahtari okunur;
    `build:` altindaki, `x-` uzantilari ve baska anahtarlar sayilmaz. Servis `build:`
    tasiyorsa `image` yerel uretilen imajin adidir -> `unresolved` + `local_build`.
    `${VAR:-varsayilan}` / `${VAR-varsayilan}` cozulur; `.env` dosyasi OKUNMAZ.
  * Cikan referans `normalize_image_reference` ile dogrulanir: yalniz beyaz
    listeli karakterler; bu deger sonradan `crane`'e arguman olarak gider, bu
    yuzden '-' ile baslayan/bosluklu/'..' iceren hicbir sey GECEMEZ.
  * Build-arg ile gercekte farkli deger gecilebilir: varsayilanla cozulen
    referanslar `note='via_default_arg'` ile isaretlenir (Coverage'da gorunur).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

MAX_FILE_BYTES = 512 * 1024
MAX_REFS_PER_FILE = 100
MAX_REF_LEN = 255

NOTE_VIA_DEFAULT = "via_default_arg"
REASON_UNSET_VARIABLE = "unset_variable"
REASON_INVALID = "invalid_reference"
REASON_EMPTY = "empty_or_multiline_value"
REASON_LOCAL_BUILD = "local_build"

_DOCKERFILE_NAMES = re.compile(r"^(?:.+\.)?(?:Dockerfile|Containerfile)(?:\..+)?$|^(?:Dockerfile|Containerfile)(?:\..+)?$", re.IGNORECASE)
_COMPOSE_NAMES = re.compile(r"^(?:docker-)?compose(?:[.\-].+)?\.ya?ml$", re.IGNORECASE)

_VAR_RE = re.compile(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)(?:(:?[-+?=])([^}]*))?\}|([A-Za-z_][A-Za-z0-9_]*))")

_HEX64 = re.compile(r"^[a-f0-9]{64}$")
_TAG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$")
_REPO_SEG_RE = re.compile(r"^[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*$")
_HOST_RE = re.compile(r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*(?::\d{1,5})?$")


def classify_path(path: str) -> Optional[str]:
    """'dockerfile' | 'compose' | None (dosya adina gore)."""
    base = path.rsplit("/", 1)[-1]
    if _COMPOSE_NAMES.match(base):
        return "compose"
    if _DOCKERFILE_NAMES.match(base):
        return "dockerfile"
    return None


@dataclass
class NormalizedRef:
    name: str  # registry/repo[:tag][@sha256:digest]
    registry: str
    repository: str
    tag: Optional[str]
    digest: Optional[str]  # 'sha256:...' (referansta sabitlenmisse)


def normalize_image_reference(raw: str) -> Optional[NormalizedRef]:
    """`[registry/]repo[:tag][@sha256:hex]` -> normalize. Gecersizse None.
    Docker Hub: registry yoksa `docker.io`, tek segment -> `library/`."""
    raw = raw.strip()
    if not raw or len(raw) > MAX_REF_LEN or raw.startswith("-") or any(c.isspace() for c in raw):
        return None
    if not re.fullmatch(r"[A-Za-z0-9._\-/:@]+", raw) or ".." in raw:
        return None
    digest: Optional[str] = None
    rest = raw
    if "@" in raw:
        rest, _, dig = raw.partition("@")
        algo, _, hexpart = dig.partition(":")
        if algo != "sha256" or not _HEX64.match(hexpart):
            return None
        digest = dig
    # tag: son '/' den sonraki ':' (registry portundan ayirt etmek icin)
    last_slash = rest.rfind("/")
    tag: Optional[str] = None
    colon = rest.rfind(":")
    if colon > last_slash:
        tag = rest[colon + 1:]
        rest = rest[:colon]
        if not _TAG_RE.match(tag):
            return None
    segments = rest.split("/")
    registry = "docker.io"
    if len(segments) > 1 and ("." in segments[0] or ":" in segments[0] or segments[0] == "localhost"):
        registry = segments[0]
        segments = segments[1:]
        if not _HOST_RE.match(registry):
            return None
    if not segments or any(not _REPO_SEG_RE.match(s) for s in segments):
        return None
    if registry in ("docker.io", "index.docker.io") and len(segments) == 1:
        segments = ["library"] + segments
    repository = "/".join(segments)
    if tag is None and digest is None:
        tag = "latest"
    name = f"{registry}/{repository}"
    if tag:
        name += f":{tag}"
    if digest:
        name += f"@{digest}"
    return NormalizedRef(name=name, registry=registry, repository=repository, tag=tag, digest=digest)


@dataclass
class ParsedImageRef:
    kind: str  # 'dockerfile' | 'compose'
    line_no: int
    stage: Optional[str]
    raw_ref: str
    status: str  # 'resolved' | 'unresolved'
    image_name: Optional[str] = None
    note: Optional[str] = None  # unresolved: neden kodu; resolved: 'via_default_arg'


def _expand(
    value: str, variables: Dict[str, Optional[str]], vars_are_defaults: bool = False
) -> Tuple[Optional[str], bool, Optional[str]]:
    """`$VAR`, `${VAR}`, `${VAR:-x}`, `${VAR-x}` genislet. Donen: (sonuc|None, varsayilan_kullanildi_mi, cozulemeyen_ad)."""
    used_default = False
    unresolved: Optional[str] = None

    def repl(match: "re.Match[str]") -> str:
        nonlocal used_default, unresolved
        name = match.group(1) or match.group(4)
        op, operand = match.group(2), match.group(3)
        current = variables.get(name)
        if current not in (None, ""):
            if vars_are_defaults:
                used_default = True  # Dockerfile ARG degeri bir VARSAYILANDIR (build-arg ezebilir)
            return current  # type: ignore[return-value]
        if op in (":-", "-") and operand is not None:
            used_default = True
            return operand
        if name in variables and current == "" and op is None:
            used_default = True
            return ""
        if unresolved is None:
            unresolved = name
        return ""

    out = _VAR_RE.sub(repl, value)
    if unresolved is not None:
        return None, used_default, unresolved
    return out, used_default, None


def _strip_quotes(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def _resolve_to_ref(
    raw: str, variables: Dict[str, Optional[str]], vars_are_defaults: bool = False
) -> Tuple[str, Optional[str], Optional[str]]:
    """Donen: (status, image_name, note)."""
    expanded, used_default, missing = _expand(raw, variables, vars_are_defaults)
    if expanded is None:
        return "unresolved", None, f"{REASON_UNSET_VARIABLE}:{(missing or '')[:60]}"
    normalized = normalize_image_reference(expanded)
    if normalized is None:
        return "unresolved", None, REASON_INVALID
    return "resolved", normalized.name, NOTE_VIA_DEFAULT if used_default else None


# --- Dockerfile --------------------------------------------------------------


def _logical_lines(text: str) -> List[Tuple[int, str]]:
    """Devam satirlarini (`\\`) birlestirir; yorum/bos satirlari atar. (ilk_satir_no, metin)."""
    out: List[Tuple[int, str]] = []
    buf = ""
    start = 0
    for i, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not buf and (not stripped or stripped.startswith("#")):
            continue
        if stripped.startswith("#") and buf:
            continue  # devam satirlari arasindaki yorum
        if not buf:
            start = i
        if stripped.endswith("\\"):
            buf += stripped[:-1] + " "
            continue
        out.append((start, (buf + stripped).strip()))
        buf = ""
    if buf:
        out.append((start, buf.strip()))
    return out


def parse_dockerfile(content: bytes) -> List[ParsedImageRef]:
    if len(content) > MAX_FILE_BYTES:
        return []
    text = content.decode("utf-8", errors="replace")
    global_args: Dict[str, Optional[str]] = {}
    stages: set = set()
    seen_from = False
    refs: List[ParsedImageRef] = []
    for line_no, line in _logical_lines(text):
        parts = line.split(None, 1)
        instruction = parts[0].upper()
        rest = parts[1] if len(parts) > 1 else ""
        if instruction == "ARG" and not seen_from:
            for token in rest.split():
                name, eq, default = token.partition("=")
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
                    global_args[name] = _strip_quotes(default) if eq else None
            continue
        if instruction != "FROM":
            continue
        seen_from = True
        tokens = rest.split()
        while tokens and tokens[0].startswith("--"):
            tokens.pop(0)  # --platform=...
        if not tokens:
            continue
        raw = _strip_quotes(tokens[0])
        stage_name: Optional[str] = None
        if len(tokens) >= 3 and tokens[1].upper() == "AS":
            stage_name = tokens[2][:100]
        is_internal = raw.lower() == "scratch" or raw.lower() in stages
        if stage_name:
            stages.add(stage_name.lower())
        if is_internal:
            continue
        status, name, note = _resolve_to_ref(raw, global_args, vars_are_defaults=True)
        refs.append(ParsedImageRef("dockerfile", line_no, stage_name, raw[:500], status, name, note))
        if len(refs) >= MAX_REFS_PER_FILE:
            break
    return refs


# --- compose (satir tabanli) ---------------------------------------------------

_KEY_LINE = re.compile(r"^(\s*)([A-Za-z0-9_.\-]+)\s*:(?:\s+(.*))?$")


def parse_compose(content: bytes) -> List[ParsedImageRef]:
    if len(content) > MAX_FILE_BYTES:
        return []
    text = content.decode("utf-8", errors="replace")
    stack: List[Tuple[int, str]] = []  # (girinti, anahtar)
    refs: List[ParsedImageRef] = []
    local_services: set = set()  # `build:` tasiyan servisler: `image` degeri YEREL uretilen imajin adidir
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.rstrip()
        if not line.strip() or line.lstrip().startswith("#") or line.lstrip().startswith("-"):
            continue
        m = _KEY_LINE.match(line.replace("\t", "  "))
        if not m:
            continue
        indent, key, value = len(m.group(1)), m.group(2), (m.group(3) or "")
        while stack and stack[-1][0] >= indent:
            stack.pop()
        path = [k for _, k in stack]
        if key == "build" and len(path) == 2 and path[0] == "services":
            local_services.add(path[1][:100])
        if key == "image" and len(path) == 2 and path[0] == "services":
            value = re.sub(r"\s+#.*$", "", value).strip()
            if not value or value in ("|", ">", "|-", ">-") or value.startswith(("&", "*", "<<")):
                refs.append(ParsedImageRef("compose", line_no, path[1][:100], value[:500], "unresolved", None, REASON_EMPTY))
            else:
                raw = _strip_quotes(value)
                status, name, note = _resolve_to_ref(raw, {})
                refs.append(ParsedImageRef("compose", line_no, path[1][:100], raw[:500], status, name, note))
            if len(refs) >= MAX_REFS_PER_FILE:
                break
        stack.append((indent, key))
    for ref in refs:
        if ref.stage in local_services:
            # Registry'ye SORULMAZ (yerel imaj adi disari gitmez); Coverage'da LOCAL_BUILD gorunur.
            ref.status, ref.image_name, ref.note = "unresolved", None, REASON_LOCAL_BUILD
    return refs


def parse_image_file(path: str, content: bytes) -> List[ParsedImageRef]:
    kind = classify_path(path)
    if kind == "dockerfile":
        return parse_dockerfile(content)
    if kind == "compose":
        return parse_compose(content)
    return []
