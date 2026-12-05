"""repo_owners tablosunu kaldir (2026-12-06 kullanici karari): "Sahipler" menusu ve
repo -> ekip CSV eslemesi uygulamadan tamamen cikarildi; tablo ve icindeki eslemeler
silinir. Sunucu kaydindaki serbest metin `hosts.owner` alani bundan BAGIMSIZDIR ve kalir.

downgrade tabloyu 0005'teki semayla bos olarak geri olusturur (silinen veri geri gelmez).

Revision ID: 0018
Revises: 0017
Create Date: 2026-12-06

"""
from typing import Sequence, Union

import sqlalchemy as sa

from alembic import op

revision: str = "0018"
down_revision: Union[str, None] = "0017"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute("DROP TABLE IF EXISTS repo_owners")


def downgrade() -> None:
    op.create_table(
        "repo_owners",
        sa.Column("id", sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column("repo_id", sa.BigInteger(), nullable=False),
        sa.Column("owner_identifier", sa.String(300), nullable=False),
        sa.Column("source", sa.String(20), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint("repo_id", "owner_identifier", "source", name="uq_repo_owners_repo_identifier_source"),
        sa.CheckConstraint("source in ('csv', 'manual', 'codeowners')", name="repo_owners_source_check"),
    )
    op.create_index("ix_repo_owners_repo_id", "repo_owners", ["repo_id"])
