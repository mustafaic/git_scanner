"""V3-1: Trivy envanter adaptoru (hibrit Hat A), R5 kor nokta siniflandirmasi, R6 gorunum politikasi."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import pytest  # noqa: E402

from adapters.trivy import INVENTORY_FLAGS, parse_inventory  # noqa: E402
from core.view_policy import in_default_view  # noqa: E402
from orchestrator.blind_spots import (  # noqa: E402
    classify_tree,
    find_non_registry_dependencies,
    find_unpinned_requirements,
    merge_file_level_spots,
)
from orchestrator.extraction import LOCKFILE_BASENAME_TO_PARSER_KEY  # noqa: E402


def _cdx(*components):
    return json.dumps({"bomFormat": "CycloneDX", "components": list(components)}).encode()


def _lib(name, version, purl):
    return {"type": "library", "name": name, "version": version, "purl": purl}


# --- Trivy envanter ---------------------------------------------------------

def test_inventory_flags_are_offline_and_scanner_free():
    """D4/ag politikasi: bos tarayici listesi (secret/misconfig YOK), DB/ag/telemetri kapali."""
    flags = " ".join(INVENTORY_FLAGS)
    assert "--scanners  " in flags or INVENTORY_FLAGS[INVENTORY_FLAGS.index("--scanners") + 1] == ""
    for needed in ("--skip-db-update", "--offline-scan", "--disable-telemetry", "--skip-java-db-update"):
        assert needed in INVENTORY_FLAGS


def test_parse_inventory_maps_ecosystems_and_names():
    raw = _cdx(
        _lib("lodash", "4.17.15", "pkg:npm/lodash@4.17.15"),
        _lib("@types/node", "14.0.1", "pkg:npm/%40types/node@14.0.1"),
        _lib("PyYAML", "5.3", "pkg:pypi/pyyaml@5.3"),
        _lib("slf4j-api", "1.7.25", "pkg:maven/org.slf4j/slf4j-api@1.7.25"),
        _lib("gin", "v1.6.3", "pkg:golang/github.com/gin-gonic/gin@v1.6.3"),
    )
    got = {(c["ecosystem"], c["name"], c["version"]) for c in parse_inventory(raw)}
    assert ("npm", "lodash", "4.17.15") in got
    assert ("npm", "@types/node", "14.0.1") in got
    assert ("PyPI", "pyyaml", "5.3") in got
    assert ("Maven", "org.slf4j:slf4j-api", "1.7.25") in got
    assert ("Go", "github.com/gin-gonic/gin", "v1.6.3") in got


def test_parse_inventory_drops_untrusted_garbage_without_crashing():
    raw = _cdx(
        {"type": "application", "name": "pnpm-lock.yaml"},                      # uygulama girdisi: atla
        _lib("x", "1", "pkg:unknowntype/x@1"),                                   # taninmayan purl tipi
        _lib("y", "", "pkg:npm/y@"),                                             # surumsuz
        {"type": "library", "name": "z", "version": "1", "purl": 123},           # bozuk tip
        _lib("a" * 400, "1", "pkg:npm/" + "a" * 400 + "@1"),                     # asiri uzun ad
        _lib("dup", "1", "pkg:npm/dup@1"), _lib("dup", "1", "pkg:npm/dup@1"),    # tekrar
        "not-a-dict",
    )
    out = parse_inventory(raw)
    assert [(c["name"], c["version"]) for c in out] == [("dup", "1")]


def test_parse_inventory_rejects_non_json():
    with pytest.raises(ValueError):
        parse_inventory(b"<html>not json</html>")
    assert parse_inventory(b"") == []


def test_hat_a_hybrid_maps_uncovered_lockfiles_to_trivy_and_keeps_old_parsers():
    for name in ("pnpm-lock.yaml", "requirements.txt", "uv.lock"):
        assert LOCKFILE_BASENAME_TO_PARSER_KEY[name] == "trivy"
    assert LOCKFILE_BASENAME_TO_PARSER_KEY["package-lock.json"] == "npm"  # eski ayristirici degismedi
    assert LOCKFILE_BASENAME_TO_PARSER_KEY["go.mod"] == "go"


# --- R5 ---------------------------------------------------------------------

def _blob(path):
    return {"type": "blob", "path": path, "mode": "100644", "sha": "x"}


def test_classify_tree_finds_all_blind_spot_categories():
    tree = [
        _blob("package.json"),                       # lockfile'siz manifest
        _blob("web/package.json"), _blob("web/package-lock.json"),  # kilitli: kor nokta degil
        _blob("vendor/lib/foo.js"), _blob("static/app.min.js"),
        {"type": "commit", "path": "ext/dep", "mode": "160000", "sha": "y"},   # submodule
        _blob("pom.xml"), _blob("requirements-dev.txt"), _blob("app/App.csproj"),
        _blob("Cargo.toml"),                         # Cargo.lock yok
        _blob("go.mod"),                             # kendi kilit dosyasi: kor nokta degil
    ]
    spots = classify_tree(tree, ["web/package-lock.json", "go.mod"])
    assert spots["submodule"]["samples"] == ["ext/dep"]
    assert spots["vendored"]["count"] == 1 and spots["minified"]["count"] == 1
    assert {"pom.xml", "requirements-dev.txt", "app/App.csproj"} <= set(spots["unrecognized_manifest"]["samples"])
    assert set(spots["manifest_without_lockfile"]["samples"]) == {"package.json", "Cargo.toml"}


def test_vendored_manifests_do_not_create_noise():
    tree = [_blob("node_modules/x/package.json"), _blob("vendor/y/pom.xml")]
    spots = classify_tree(tree, [])
    assert "manifest_without_lockfile" not in spots and "unrecognized_manifest" not in spots
    assert spots["vendored"]["count"] == 2


def test_samples_are_capped_and_counted():
    tree = [_blob(f"vendor/a{i}.js") for i in range(50)]
    spots = classify_tree(tree, [])
    assert spots["vendored"]["count"] == 50 and len(spots["vendored"]["samples"]) == 10


def test_non_registry_dependencies_detected():
    content = b'''{"dependencies": {
 "a": {"version": "git+https://github.com/x/y.git#abc"},
 "b": {"version": "github:foo/bar"},
 "c": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/c/-/c-1.0.0.tgz"}}}'''
    found = find_non_registry_dependencies("package-lock.json", content)
    assert len(found) == 2 and not any("registry.npmjs.org" in f for f in found)
    gomod = b"module x\nrequire a v1\nreplace a => ../local/a\n"
    assert find_non_registry_dependencies("go.mod", gomod) == ["replace a => ../local/a"]


def test_unpinned_requirements_detected():
    content = b"requests==2.19.1\nDjango>=2.0,<3\nflask  # comment\n-r other.txt\n--index-url https://x\ngit+https://x/y\nPyYAML == 5.3\n"
    assert find_unpinned_requirements(content) == ["Django>=2.0,<3", "flask"]


def test_merge_file_level_spots_adds_categories():
    spots = merge_file_level_spots({}, [{"path": "r.txt", "unpinned_requirements": ["flask"]},
                                         {"path": "p.json", "non_registry_deps": ["git+https://x"]}])
    assert spots["unpinned_requirement"]["samples"] == ["r.txt: flask"]
    assert spots["git_url_dependency"]["count"] == 1


# --- R6 ---------------------------------------------------------------------

@pytest.mark.parametrize("kev,score,visible", [
    (False, 9.8, True), (False, 7.0, True), (False, 6.9, False), (False, 2.0, False),
    (True, 2.0, True), (False, None, True), (True, None, True),
])
def test_default_view_policy(kev, score, visible):
    assert in_default_view(kev, score) is visible
