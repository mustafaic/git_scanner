"""Store an optional, uncropped profile photo alongside each thumbnail."""
import sqlalchemy as sa
from alembic import op

revision = "0023"
down_revision = "0022"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("avatar_large", sa.LargeBinary(), nullable=True))


def downgrade() -> None:
    op.drop_column("users", "avatar_large")
