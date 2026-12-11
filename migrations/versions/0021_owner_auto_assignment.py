"""Otomatik sahip atama (2026-12-11 kullanici istegi): repoda en cok commit atan kisi o reponun sahibi olur.

- users.github_login: panel kullanicisi <-> GitHub kullanici adi eslesmesi (buyuk/kucuk harf ayrimsiz benzersiz).
- repo_contributors: reponun en cok commit atanlari (yalniz GitHub kullanici adi + commit sayisi; e-posta/ad yok).
- repositories.contributors_synced_at / owner_locked: son cekilis zamani; "bu repoda otomatik atama yapma".
- resource_owners.source: 'manual' | 'auto' -- otomatik atama yalniz 'auto' satirlari yonetir.

Revision ID: 0021
Revises: 0020
Create Date: 2026-12-11

"""
from typing import Sequence, Union

import sqlalchemy as sa

from alembic import op

revision: str = "0021"
down_revision: Union[str, None] = "0020"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("users", sa.Column("github_login", sa.String(100), nullable=True))
    op.create_index("uq_users_github_login", "users", [sa.text("lower(github_login)")], unique=True,
                    postgresql_where=sa.text("github_login IS NOT NULL"))
    op.add_column("repositories", sa.Column("contributors_synced_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("repositories", sa.Column("owner_locked", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.add_column("resource_owners", sa.Column("source", sa.String(10), nullable=False, server_default="manual"))
    op.create_check_constraint("resource_owners_source_check", "resource_owners", "source in ('manual','auto')")
    op.create_table(
        "repo_contributors",
        sa.Column("id", sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column("repo_id", sa.BigInteger(), sa.ForeignKey("repositories.github_repo_id", ondelete="CASCADE"), nullable=False),
        sa.Column("login", sa.String(100), nullable=False),
        sa.Column("contributions", sa.Integer(), nullable=False),
        sa.Column("fetched_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint("repo_id", "login", name="uq_repo_contributors"),
    )
    op.create_index("ix_repo_contributors_repo_id", "repo_contributors", ["repo_id"])


def downgrade() -> None:
    op.drop_index("ix_repo_contributors_repo_id", table_name="repo_contributors")
    op.drop_table("repo_contributors")
    op.drop_constraint("resource_owners_source_check", "resource_owners", type_="check")
    op.drop_column("resource_owners", "source")
    op.drop_column("repositories", "owner_locked")
    op.drop_column("repositories", "contributors_synced_at")
    op.drop_index("uq_users_github_login", table_name="users")
    op.drop_column("users", "github_login")
