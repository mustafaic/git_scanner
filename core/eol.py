"""S4a: surumlu destek-sonu (EOL) tablosu. Veri `core/data/eol.json` (tools/generate_eol_table.py ile
herkese acik resmi kaynaklardan uretilir). Tabloda olmayan OS/surum 'unknown' (EOL_UNKNOWN): tahmin yok."""

from __future__ import annotations

import datetime as dt
import json
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

TABLE_PATH = Path(__file__).resolve().parent / "data" / "eol.json"

SUPPORTED = "supported"
EOL = "eol"
UNKNOWN = "unknown"


@lru_cache(maxsize=1)
def load_table() -> Dict[str, Any]:
    return json.loads(TABLE_PATH.read_text(encoding="utf-8"))


def eol_status(os_id: Optional[str], version_id: Optional[str], today: Optional[dt.date] = None) -> Tuple[str, Optional[dt.date]]:
    """(durum, destek sonu tarihi). Debian/RHEL major, Ubuntu 'YY.MM' ile aranir."""
    version = (version_id or "").strip()
    if os_id in ("debian", "rhel"):
        version = version.split(".")[0]
    raw = load_table()["end_of_support"].get(os_id or "", {}).get(version)
    if raw is None:
        return UNKNOWN, None
    end = dt.date.fromisoformat(raw)
    today = today or dt.datetime.now(dt.timezone.utc).date()
    return (EOL if today > end else SUPPORTED), end
