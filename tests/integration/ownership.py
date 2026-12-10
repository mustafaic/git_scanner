"""Test yardimcisi: bir goruntuleyiciyi o an kayitli TUM kaynaklarin sahibi yapar (kaynak sahipligi, 2026-12-10).

Sahiplikten once yazilmis "goruntuleyici okur ama degistiremez" testleri, goruntuleyicinin artik yalniz sahibi
oldugu kaynaklari gormesi nedeniyle kaynaklari once ona atar; testin amaci (yazma yetkisi yok) degismez."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from core.access import KIND_HOST, KIND_IMAGE, KIND_REPO, known_image_names, set_owned
from core.models import Host, Repository, User


def grant_everything(bind: Any, username: str) -> None:
    session = sessionmaker(bind=bind, future=True)() if isinstance(bind, Engine) else bind
    try:
        user_id = session.execute(select(User.id).where(User.username == username)).scalar_one()
        set_owned(session, user_id, KIND_REPO, [str(r) for r in session.execute(select(Repository.github_repo_id)).scalars()])
        set_owned(session, user_id, KIND_HOST, [str(h) for h in session.execute(select(Host.id)).scalars()])
        set_owned(session, user_id, KIND_IMAGE, known_image_names(session))
        session.commit()
    finally:
        if isinstance(bind, Engine):
            session.close()


__all__ = ["grant_everything", "Session"]
