"""Remove the per-repository automatic assignment lock."""
import sqlalchemy as sa
from alembic import op

revision = "0024"
down_revision = "0023"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_column("repositories", "owner_locked")


def downgrade() -> None:
    op.add_column("repositories", sa.Column("owner_locked", sa.Boolean(), nullable=False, server_default=sa.false()))
