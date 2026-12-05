"""images.scan_excluded + scan_exclude_reason (repositories.scan_excluded ile AYNI
desen -- admin'in bir imaji gecici olarak taramadan cikarabilmesi, master_prompt.md
6 A3/A10 ile ayni "dahil/hariç + gerekçe, audit'li" ilkesi).

Revision ID: 0017
Revises: 0016
Create Date: 2026-12-05

"""
from typing import Sequence, Union

import sqlalchemy as sa

from alembic import op

revision: str = "0017"
down_revision: Union[str, None] = "0016"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("images", sa.Column("scan_excluded", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.add_column("images", sa.Column("scan_exclude_reason", sa.Text(), nullable=True))


def downgrade() -> None:
    op.drop_column("images", "scan_exclude_reason")
    op.drop_column("images", "scan_excluded")
