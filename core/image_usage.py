"""A2: hangi imaj digest'i KULLANIMDA? Orchestrator (edinim/kapanis) ve panel AYNI tanimi kullanir.

`images.digest` anahtari platform manifest digest'idir (arsivden ice aktarilan yerel imajda imaj ID'si).
Kaynaklar:
  * repo (yaklasik): guncel Dockerfile/compose referansinin platform digest'i (henuz cozulmediyse
    etiketin digest'i);
  * calisan (kesin): hostta CALISAN container'in dogrulanmis platform digest'i;
  * korunan: container imaji degisti ama yeni imaj henuz belirlenmedi / degisiklik gate'ten gecmis bir
    envanterle dogrulanmadi -> onceki digest KAPATILMAZ."""

from __future__ import annotations

from typing import List, Set

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from core.models import ImageInstance, RepoImageRef

UNDETERMINED_ORIGINS = ("pending", "unknown")


def repo_digest_expr():
    return func.coalesce(RepoImageRef.platform_digest, RepoImageRef.digest)


def repo_digests(session: Session) -> List[str]:
    expr = repo_digest_expr()
    return list(session.execute(
        select(expr).where(RepoImageRef.is_current.is_(True), expr.is_not(None)).distinct()
    ).scalars().all())


def running_digests(session: Session) -> List[str]:
    return list(session.execute(
        select(ImageInstance.platform_digest)
        .where(ImageInstance.running.is_(True), ImageInstance.platform_digest.is_not(None)).distinct()
    ).scalars().all())


def held_digests(session: Session) -> List[str]:
    return list(session.execute(
        select(ImageInstance.held_digest).where(
            ImageInstance.running.is_(True), ImageInstance.held_digest.is_not(None),
            or_(
                ImageInstance.origin.in_(UNDETERMINED_ORIGINS),
                ImageInstance.confirmed_at.is_(None),
                ImageInstance.confirmed_at < ImageInstance.first_seen_at,
            ),
        ).distinct()
    ).scalars().all())


def digests_in_use(session: Session) -> Set[str]:
    return set(repo_digests(session)) | set(running_digests(session)) | set(held_digests(session))
