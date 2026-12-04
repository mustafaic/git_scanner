"""A2: `docker save` arsivi ice aktarma ONAYI (admin). Arsivi orchestrator'in imaj dongusu isler.

  python -m tools.import_image_archive --host web-01 --image-id sha256:<64 hex> --approved-by <admin>

`HOST_IMAGE_SAVE_ENABLED=false` (varsayilan) iken reddeder. Yalniz o hostta CALISAN ve registry'den
edinilemeyen (yerel build vb.) imaj icin onay verilebilir. Onay audit_log'a yazilir."""

from __future__ import annotations

import argparse
import sys
from typing import List, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from core.config import load_settings
from core.db import init_engine, session_scope
from core.models import AuditLog, Host, ImageInstance, User


class ApprovalError(ValueError):
    pass


def approve(session: Session, enabled: bool, hostname: str, image_id: str, approved_by: str) -> int:
    """Donen: onaylanan container kaydi sayisi."""
    if not enabled:
        raise ApprovalError("image_save_disabled")
    user = session.execute(select(User).where(User.username == approved_by)).scalar_one_or_none()
    if user is None or not user.is_active or user.role != "admin":
        raise ApprovalError("approver_must_be_active_admin")
    host = session.execute(select(Host).where(Host.hostname == hostname)).scalar_one_or_none()
    if host is None or not host.enabled:
        raise ApprovalError("unknown_or_disabled_host")
    rows = session.execute(
        select(ImageInstance).where(
            ImageInstance.host_id == host.id, ImageInstance.image_id == image_id, ImageInstance.running.is_(True))
    ).scalars().all()
    if not rows:
        raise ApprovalError("image_not_running_on_host")
    pending = [r for r in rows if r.platform_digest is None]
    if not pending:
        raise ApprovalError("image_already_assessable")
    for row in pending:
        row.import_approved_by = user.username
    session.add(AuditLog(
        actor_user_id=user.id, actor_username=user.username, action="host_image_import_approved", target_type="host",
        target_id=str(host.id), detail={"hostname": host.hostname, "image_id": image_id, "containers": len(pending)},
    ))
    return len(pending)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Approve importing a docker save archive (admin, off by default).")
    parser.add_argument("--host", required=True)
    parser.add_argument("--image-id", required=True)
    parser.add_argument("--approved-by", required=True)
    args = parser.parse_args(argv)
    cfg = load_settings()
    init_engine(cfg.database_url)
    try:
        with session_scope() as session:
            count = approve(session, cfg.host_image_save_enabled, args.host, args.image_id, args.approved_by)
    except ApprovalError as exc:
        print(f"reddedildi: {exc}", file=sys.stderr)
        return 1
    print(f"onaylandi: {count} container. Arsiv {cfg.image_import_dir}/{args.image_id.split(':', 1)[-1]}.tar "
          "mevcutsa sonraki imaj dongusunde islenir.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
