"""Her servis imaji, giris modulunun (dolayli olarak) import ettigi TUM yerel paketleri icermeli.

Testler depo kokunu bagladigi icin eksik `COPY` testlerde gorunmez: A2'de panel imaji `adapters` olmadan
`ModuleNotFoundError` ile acilamiyordu."""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Iterator, Set

import pytest

ROOT = Path(__file__).resolve().parents[2]
LOCAL = ("adapters", "app", "core", "executor", "orchestrator", "tools", "watchdog", "worker")


def _module_file(name: str):
    base = ROOT.joinpath(*name.split("."))
    for candidate in (base.with_suffix(".py"), base / "__init__.py"):
        if candidate.is_file():
            return candidate
    return None


def _imports(path: Path) -> Iterator[str]:
    """Fonksiyon icindeki gec importlar dahil tum `import` ifadeleri."""
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield alias.name
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            yield node.module
            for alias in node.names:  # `from app import routes_x`
                yield f"{node.module}.{alias.name}"


def _closure(entries) -> Set[str]:
    todo, seen = list(entries), set()
    while todo:
        name = todo.pop()
        if name in seen or name.split(".")[0] not in LOCAL:
            continue
        path = _module_file(name)
        if path is None:
            continue
        seen.add(name)
        todo.extend(_imports(path))
    return seen


def _copied(dockerfile: str) -> Set[str]:
    out = set()
    for line in (ROOT / "deploy" / dockerfile).read_text(encoding="utf-8").splitlines():
        m = re.match(r"^COPY\s+(?!--from)(\S+)\s+\S+", line)
        if m:
            out.add(m.group(1).rstrip("/"))
    return out


@pytest.mark.parametrize("dockerfile,entries", [
    ("Dockerfile.app", ["app.main", "tools.create_admin"]),
    ("Dockerfile.worker", ["worker.main"]),
    ("Dockerfile.executor", ["executor.main", "executor.image_save"]),
    ("Dockerfile.watchdog", ["watchdog.main"]),
    ("Dockerfile.orchestrator", ["orchestrator.main", "tools.inventory_report", "tools.import_image_archive",
                                 "tools.backup", "tools.restore", "tools.provision_db_roles"]),
])
def test_image_contains_every_local_package_it_imports(dockerfile, entries):
    copied = _copied(dockerfile)
    modules = _closure(entries)
    assert modules, entries
    missing = sorted(
        name for name in modules
        if name.split(".")[0] not in copied and _module_file(name).relative_to(ROOT).as_posix() not in copied)
    assert missing == [], f"{dockerfile} eksik COPY: {missing}"
