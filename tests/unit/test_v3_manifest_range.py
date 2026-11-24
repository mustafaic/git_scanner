"""R4: manifest kisit ayristirma + aralik kesisimi (univers). Saf birim testleri."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import pytest  # noqa: E402

from core.manifest_parser import parse_package_json, parse_requirements_unpinned  # noqa: E402
from orchestrator.manifest_extract import find_manifest_candidates  # noqa: E402
from orchestrator.manifest_match import NONE, OVERLAP, UNDETERMINED, constraint_overlap  # noqa: E402


def _aff(eco, name, *events, versions=None, type_="SEMVER"):
    a = {"package": {"ecosystem": eco, "name": name}, "ranges": [{"type": type_, "events": list(events)}]}
    if versions:
        a["versions"] = versions
    return a


LODASH_LIKE = _aff("npm", "x", {"introduced": "4.0.0"}, {"fixed": "4.17.21"})


# --- parser -----------------------------------------------------------------

def test_package_json_ranges_scopes_and_skips():
    pj = json.dumps({
        "dependencies": {"a": "^1.2.0", "b": "*", "c": "latest", "d": "git+https://x/y.git", "e": "workspace:*",
                         "f": "file:../f", "g": ">=1 <2 || >=3", "h": "npm:other@1"},
        "devDependencies": {"t": "~2.0.1"}, "optionalDependencies": {"o": "1.x"},
    }).encode()
    deps, skipped = parse_package_json(pj)
    got = {(d.name, d.constraint, d.scope) for d in deps}
    assert got == {("a", "^1.2.0", "prod"), ("b", "*", "prod"), ("g", ">=1 <2 || >=3", "prod"),
                   ("t", "~2.0.1", "dev"), ("o", "1.x", "optional")}
    assert {s.split(":")[0] for s in skipped} == {"c", "d", "e", "f", "h"}  # kisit degil -> sessiz kalmaz


def test_package_json_garbage_is_safe():
    assert parse_package_json(b"not json")[1] == ["manifest_unparsable"]
    assert parse_package_json(b"[]")[1] == ["manifest_unparsable"]
    assert parse_package_json(b"[" * 100000)[1] == ["manifest_unparsable"]  # derin ic ice -> RecursionError yakalanir
    assert parse_package_json(b"x" * (2 * 1024 * 1024))[1] == ["manifest_too_large"]


def test_requirements_only_unpinned_lines_with_normalized_specs():
    content = (b"requests==2.19.1\nDjango>=2.0,<3\nflask\nPyYAML == 5.3\nattrs~=21.2.0\nnumpy==1.*\n"
               b"-r other.txt\n-e .\ngit+https://x/y\nfoo[extra]>=1.0 ; python_version<'3.9'\n# comment\n")
    got = {(d.name, d.constraint) for d in parse_requirements_unpinned(content)}
    assert got == {("Django", ">=2.0,<3"), ("flask", "*"), ("attrs", ">=21.2.0,<21.3"), ("numpy", ">=1,<2"), ("foo", ">=1.0")}


# --- kesisim ----------------------------------------------------------------

@pytest.mark.parametrize("constraint,expected", [
    ("^4.17.0", OVERLAP),        # [4.17.0,5.0.0) ∩ [4.0.0,4.17.21)
    ("^4.17.21", NONE),          # alt sinir = advisory ustu (haric) -> ayrik
    ("^5.0.0", NONE),
    ("^3.0.0", NONE),            # advisory altinda
    ("*", OVERLAP), ("", OVERLAP),
    ("~4.17.5", OVERLAP), ("1.x", NONE), ("4.x", OVERLAP),
    (">=3 <4 || >=4.5 <5", OVERLAP),
    (">=5 <6 || >=7", NONE),
    (">4.17.20", OVERLAP),       # ACIK alt sinir: sinir-noktasi denemesi bunu KACIRIRDI
    (">4.17.21", NONE),
    ("<=4.0.0", OVERLAP),        # dahil ust sinir = advisory alt sinirina esit
    ("<4.0.0", NONE),            # haric ust sinir = advisory alt sinirina esit
    ("4.17.20", OVERLAP), ("4.17.21", NONE),
])
def test_npm_overlap_cases(constraint, expected):
    assert constraint_overlap("npm", constraint, LODASH_LIKE) == expected


def test_unparsable_constraint_is_undetermined_not_silently_none():
    assert constraint_overlap("npm", "latest", LODASH_LIKE) == UNDETERMINED
    assert constraint_overlap("npm", "~> 1.2", LODASH_LIKE) == UNDETERMINED
    assert constraint_overlap("Go", "^1.0.0", LODASH_LIKE) == UNDETERMINED      # desteklenmeyen ekosistem


def test_advisory_with_unparsable_events_is_undetermined():
    bad = _aff("npm", "x", {"introduced": "not-a-version"}, {"fixed": "also-bad"})
    assert constraint_overlap("npm", "^1.0.0", bad) == UNDETERMINED


def test_advisory_last_affected_is_inclusive_and_no_fix_is_open_ended():
    last = _aff("npm", "x", {"introduced": "0"}, {"last_affected": "2.0.0"})
    assert constraint_overlap("npm", ">=2.0.0", last) == OVERLAP     # 2.0.0 dahil
    assert constraint_overlap("npm", ">2.0.0", last) == NONE
    nofix = _aff("npm", "x", {"introduced": "3.0.0"})
    assert constraint_overlap("npm", "^9.0.0", nofix) == OVERLAP     # duzeltme yok: acik uclu
    assert constraint_overlap("npm", "^2.0.0", nofix) == NONE


def test_advisory_versions_list_is_honoured():
    only_list = {"package": {"ecosystem": "npm", "name": "x"}, "versions": ["1.0.0", "1.0.1"]}
    assert constraint_overlap("npm", "^1.0.0", only_list) == OVERLAP
    assert constraint_overlap("npm", "^2.0.0", only_list) == NONE


def test_pypi_overlap_cases():
    adv = _aff("PyPI", "django", {"introduced": "0"}, {"fixed": "2.2.4"}, type_="ECOSYSTEM")
    assert constraint_overlap("PyPI", ">=2.0,<3", adv) == OVERLAP
    assert constraint_overlap("PyPI", ">=2.2.4,<3", adv) == NONE
    assert constraint_overlap("PyPI", ">=2.2.3", adv) == OVERLAP
    assert constraint_overlap("PyPI", "~=2.2.0", adv) == OVERLAP     # ~= cevirisi
    assert constraint_overlap("PyPI", "==3.*", adv) == NONE
    assert constraint_overlap("PyPI", "*", adv) == OVERLAP
    assert constraint_overlap("PyPI", "!=1.5,>=3.0", adv) == NONE    # != yok sayilir (muhafazakar), aralik ayrik


# --- aday secimi ------------------------------------------------------------

def _b(path, sha="s"):
    return {"type": "blob", "path": path, "sha": sha}


def test_manifest_candidates_respect_lockfiles_workspaces_and_vendoring():
    tree = [
        _b("package.json"),                                   # kilitsiz kok -> ADAY
        _b("app/package.json"), _b("app/package-lock.json"),  # kilitli
        _b("mono/package.json"), _b("mono/yarn.lock"), _b("mono/packages/a/package.json"),  # workspace kok kilidi alt paketi kapsar
        _b("tools/cli/package.json"),                         # ust dizinde kilit yok -> ADAY (kok package.json kilitsiz)
        _b("node_modules/x/package.json"), _b("vendor/y/package.json"),
        _b("requirements.txt"), _b("svc/requirements.txt"),
    ]
    got = {(p, kind) for p, _, kind in find_manifest_candidates(tree, ["requirements.txt"])}
    assert got == {("package.json", "package.json"), ("tools/cli/package.json", "package.json"), ("requirements.txt", "requirements.txt")}
