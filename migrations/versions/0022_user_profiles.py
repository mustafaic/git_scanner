"""Profile names and re-encoded thumbnails."""
import sqlalchemy as sa
from alembic import op

revision = "0022"
down_revision = "0021"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("full_name", sa.String(120)))
    op.add_column("users", sa.Column("avatar", sa.LargeBinary()))
    op.add_column("users", sa.Column("avatar_version", sa.String(16)))


def downgrade() -> None:
    op.drop_column("users", "avatar_version")
    op.drop_column("users", "avatar")
    op.drop_column("users", "full_name")
