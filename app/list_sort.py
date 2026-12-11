"""Liste sayfalarinda sutun bazli siralama (?sort=&dir=asc|desc). Her route kendi izin
verilen sutun eslemesini (ORM kolonu) tanimlar; gecersiz/bos `sort` -> cagiranin kendi
varsayilan siralamasina duser (bkz. _macros.html::sort_th)."""

from __future__ import annotations

from typing import Optional


def resolve_sort(columns: dict, sort: str, dir: str) -> tuple[str, str, Optional[object]]:
    """columns: {anahtar: ORM sutunu}. Donen: (resolved_sort, resolved_dir, order_by_ifadesi).
    `sort` taninmiyorsa ifade None doner -- cagiran kendi varsayilan order_by'ina duser.
    `sort` "sutun:yon" bicimindeyse (filtre cubugundaki "Sirala" secimi) yon oradan alinir."""
    if sort and ":" in sort:
        sort, _sep, dir = sort.partition(":")
    col = columns.get(sort)
    if col is None:
        return "", "desc", None
    resolved_dir = "asc" if dir == "asc" else "desc"
    expr = (col.asc() if resolved_dir == "asc" else col.desc()).nullslast()
    return sort, resolved_dir, expr
