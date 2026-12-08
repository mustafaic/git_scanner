"""Gunluk ozeti hemen onizler ya da gonderir (sunum/deneme). Normalde ozet orchestrator tarafindan gunde
bir kez otomatik gonderilir; bu arac ayni metni uretir.

  docker compose -f deploy/docker-compose.yml exec orchestrator python tools/send_daily_digest.py          # yalniz yazdirir
  docker compose -f deploy/docker-compose.yml exec orchestrator python tools/send_daily_digest.py --send   # e-posta + Teams

--send: panelde (Ayarlar) acik olan kanallara, o gunku otomatik ozetin yerine gecmeden ayri bir mesaj olarak
gonderir. E-posta icin alici listesi ve SMTP ayari, Teams icin webhook ve 'Gunluk ozet' olayi acik olmalidir."""

from __future__ import annotations

import argparse
import datetime as dt
import sys
from pathlib import Path
from typing import List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.config import load_settings  # noqa: E402
from core.db import init_engine, session_scope  # noqa: E402
from core.digest import build_digest, digest_counts  # noqa: E402
from core.settings_store import effective_panel_url, notification_rules  # noqa: E402


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Preview or send the daily digest now.")
    parser.add_argument("--send", action="store_true", help="e-posta ve Teams kanallarina gonder (varsayilan: yalniz yazdir)")
    args = parser.parse_args(argv)
    config = load_settings()
    init_engine(config.database_url)
    if not args.send:
        since = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=config.daily_jobs_interval_hours)
        with session_scope() as session:
            counts = digest_counts(
                session, since, images=config.image_scan_enabled or config.host_image_scan_enabled,
                servers=config.host_scan_enabled, scope=notification_rules(session)["scope"])
            digest = build_digest(counts, panel_url=effective_panel_url(session, config.panel_base_url),
                                  tz_name=config.display_timezone)
        print(f"Konu: {digest['subject']}\n\n{digest['body']}\n\n--- Teams mesajı (yalnız sayılar) ---\n{digest['teams']}")
        return 0

    from orchestrator import main as om

    with session_scope() as session:
        smtp, recipients = om._build_notification_config(session)
        teams = om._build_teams_config(session)
        if not (smtp and recipients) and not teams:
            print("Gonderilecek kanal yok: panelde e-posta (alici + SMTP) ya da Teams (webhook + 'Gunluk ozet') acik olmali.",
                  file=sys.stderr)
            return 2
        om._send_daily_digest(session, smtp, recipients, teams, force=True)
    channels = [name for name, on in (("e-posta", bool(smtp and recipients)), ("Teams", bool(teams))) if on]
    print("Gonderim denendi: " + ", ".join(channels) + " (hata varsa orchestrator loguna yazilir).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
