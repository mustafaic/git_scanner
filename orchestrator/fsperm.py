"""Orchestrator (root) -> worker (UID 10001) paylasilan salt-okunur volume'lar icin izin duzeltme.
crane/trivy bazi surumlerde dizinleri 0700 acar; worker okuyamaz. Yalniz OKUMA acilir."""

from __future__ import annotations

import os
from pathlib import Path


def make_world_readable(root: Path) -> None:
    for dirpath, dirnames, filenames in os.walk(root):
        try:
            os.chmod(dirpath, 0o755)
        except OSError:
            pass
        for name in filenames:
            try:
                os.chmod(os.path.join(dirpath, name), 0o644)
            except OSError:
                pass
