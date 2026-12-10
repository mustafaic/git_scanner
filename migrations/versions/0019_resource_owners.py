"""Kaynak sahipligi (2026-12-10 kullanici istegi): `resource_owners` (kullanici <-> repo / imaj adi / sunucu)
ve `users.email` + `users.notify_email`. Goruntuleyici yalniz sahibi oldugu kaynaklari gorur ve yalniz onlar
icin bildirim alir (core/access.py). 0018'de kaldirilan `repo_owners` (repo -> ekip CSV eslemesi) ile ilgisi
yoktur: bu tablo panel kullanicilarina baglidir.

Revision ID: 0019
Revises: 0018
Create Date: 2026-12-10

"""
from typing import Sequence, Union

import sqlalchemy as sa

from alembic import op

revision: str = "0019"
down_revision: Union[str, None] = "0018"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("users", sa.Column("email", sa.String(254), nullable=True))
    op.add_column("users", sa.Column("notify_email", sa.Boolean(), nullable=False, server_default=sa.true()))
    op.create_table(
        "resource_owners",
        sa.Column("id", sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column("user_id", sa.BigInteger(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("resource_type", sa.String(10), nullable=False),
        sa.Column("resource_key", sa.String(500), nullable=False),
        sa.Column("created_by_user_id", sa.BigInteger(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint("user_id", "resource_type", "resource_key", name="uq_resource_owners"),
        sa.CheckConstraint("resource_type in ('repo','image','host')", name="resource_owners_type_check"),
    )
    op.create_index("ix_resource_owners_user_id", "resource_owners", ["user_id"])
    op.create_index("ix_resource_owners_resource", "resource_owners", ["resource_type", "resource_key"])


def downgrade() -> None:
    op.drop_index("ix_resource_owners_resource", table_name="resource_owners")
    op.drop_index("ix_resource_owners_user_id", table_name="resource_owners")
    op.drop_table("resource_owners")
    op.drop_column("users", "notify_email")
    op.drop_column("users", "email")
