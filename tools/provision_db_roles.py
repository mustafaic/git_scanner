#!/usr/bin/env python3
"""Executor DB rolunu yetkilendirir ve (parola dosyasi varsa) giris acar.

Kullanim: `python tools/provision_db_roles.py` -- `migrate` servisi her calismasinda ve her restore'dan
sonra. DATABASE_URL sema sahibi/superuser olmalidir. Parola `EXECUTOR_DB_PASSWORD_FILE`'dan okunur
(varsayilan /run/executor-db/password); ASLA loglanmaz. Dosya yoksa rol NOLOGIN kalir: executor
baglanamaz (host taramasi varsayilan kapali oldugu icin bu normaldir)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sqlalchemy import create_engine, text  # noqa: E402

from core.config import load_settings  # noqa: E402
from core.db_roles import ROLE, apply_statements, run_sql  # noqa: E402

MIN_PASSWORD_LENGTH = 16


def read_password(path: str) -> str:
    """Bos/yok dosya -> ''. Cok kisa parola hata."""
    try:
        value = Path(path).read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        return ""
    if value and len(value) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"executor DB parolasi en az {MIN_PASSWORD_LENGTH} karakter olmali")
    return value


def provision(database_url: str, password: str) -> str:
    """Donen: 'login' | 'nologin'."""
    engine = create_engine(database_url, future=True)
    try:
        with engine.begin() as conn:
            run_sql(conn, apply_statements())
            if not password:
                return "nologin"
            # ALTER ROLE parametre kabul etmez: parolayi sunucu tarafinda format(%L) ile kacir.
            sql = conn.execute(
                text("SELECT format('ALTER ROLE %I WITH LOGIN PASSWORD %L', CAST(:r AS text), CAST(:p AS text))"),
                {"r": ROLE, "p": password},
            ).scalar_one()
            run_sql(conn, [sql])
        return "login"
    finally:
        engine.dispose()


def main() -> int:
    settings = load_settings()
    try:
        password = read_password(settings.executor_db_password_file)
        state = provision(settings.database_url, password)
    except Exception as exc:  # noqa: BLE001 -- parola iceren SQL metni ASLA yazdirilmaz
        print(f"HATA: executor DB rolu hazirlanamadi: {type(exc).__name__}", file=sys.stderr)
        return 1
    if state == "nologin":
        print(f"UYARI: parola dosyasi yok; {ROLE} NOLOGIN (executor baglanamaz).")
    else:
        print(f"{ROLE} rolu hazir (login).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
