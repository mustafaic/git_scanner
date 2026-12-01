"""A2: join repo references and running containers on the platform digest; IMAGE_NOT_RUNNING safety.

- repo_image_refs.platform_digest: `images` anahtari (bos ise etiketin digest'i kullanilir).
- image_instances.held_digest / confirmed_at: imaj degisiminde onceki digest erken kapanmasin.
- images.acquired_via ('registry' | 'archive'), images.seen_running_at (kapanis nedeni secimi).
- image_instances.import_approved_by: admin onayli `docker save` arsivi ice aktarma istegi.
- executor_save_audit() fonksiyonu (core/db_roles.py).

Geriye alma: sutunlar silinir; platform digest'ine tasinmis imaj satirlari tasinmis kalir (eski surum
yeniden cozumde index digest'iyle yeni satir acar).

Revision ID: 0014
Revises: 0013
Create Date: 2026-12-01

"""
from typing import Sequence, Union

import sqlalchemy as sa

from alembic import op
from core.db_roles import apply_statements, run_sql

revision: str = "0014"
down_revision: Union[str, None] = "0013"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("repo_image_refs", sa.Column("platform_digest", sa.String(100), nullable=True))
    op.create_index("ix_repo_image_refs_platform_digest", "repo_image_refs", ["platform_digest"])
    op.add_column("image_instances", sa.Column("held_digest", sa.String(80), nullable=True))
    op.add_column("image_instances", sa.Column("confirmed_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("images", sa.Column("acquired_via", sa.String(10), nullable=False, server_default="registry"))
    op.add_column("images", sa.Column("seen_running_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("image_instances", sa.Column("import_approved_by", sa.String(255), nullable=True))
    run_sql(op.get_bind(), apply_statements())


def downgrade() -> None:
    run_sql(op.get_bind(), ["DROP FUNCTION IF EXISTS executor_save_audit(text, text, jsonb)"])
    op.drop_column("image_instances", "import_approved_by")
    op.drop_column("images", "seen_running_at")
    op.drop_column("images", "acquired_via")
    op.drop_column("image_instances", "confirmed_at")
    op.drop_column("image_instances", "held_digest")
    op.drop_index("ix_repo_image_refs_platform_digest", table_name="repo_image_refs")
    op.drop_column("repo_image_refs", "platform_digest")
