"""GitHub baglantilari (2026-12-11 kullanici istegi): bir token -> cok repo.

- `github_connections`: admin'in panelden girdigi token (Fernet ile sifreli, `repo_token_encryption_key`) + kapsam
  ayarlari. Token suresi dolunca TEK yerden yenilenir; bagli tum repolar onu kullanir.
- `github_connection_repos`: token'in gordugu (ya da listeyle istenen) repolar ve admin'in secimi. Senkron
  sirasinda secilen + gorunen repolar `repositories`'e yazilir; secimden cikan / erisimi kalkan repo pasif olur.
- `repositories.connection_id` + `discovered_via='connection'`.

Revision ID: 0020
Revises: 0019
Create Date: 2026-12-11

"""
from typing import Sequence, Union

import sqlalchemy as sa

from alembic import op

revision: str = "0020"
down_revision: Union[str, None] = "0019"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "github_connections",
        sa.Column("id", sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("encrypted_token", sa.Text(), nullable=False),
        sa.Column("mode", sa.String(20), nullable=False, server_default="discover"),
        sa.Column("owner_filter", sa.Text(), nullable=True),
        sa.Column("auto_add_new", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("skip_archived", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("skip_forks", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("status", sa.String(20), nullable=False, server_default="pending"),
        sa.Column("token_login", sa.String(255), nullable=True),
        sa.Column("token_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_synced_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("sync_requested_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("created_by_user_id", sa.BigInteger(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("mode in ('discover','list')", name="github_connections_mode_check"),
        sa.CheckConstraint("status in ('pending','preview','active','error')", name="github_connections_status_check"),
    )
    op.create_table(
        "github_connection_repos",
        sa.Column("id", sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column("connection_id", sa.BigInteger(), sa.ForeignKey("github_connections.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("github_repo_id", sa.BigInteger(), nullable=True),
        sa.Column("full_name", sa.String(500), nullable=False),
        sa.Column("default_branch", sa.String(255), nullable=True),
        sa.Column("visibility", sa.String(20), nullable=True),
        sa.Column("archived", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("fork", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("selected", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("state", sa.String(20), nullable=False, server_default="pending"),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("state in ('pending','visible','gone','not_found')", name="github_connection_repos_state_check"),
        sa.UniqueConstraint("connection_id", "full_name", name="uq_github_connection_repos_name"),
    )
    op.create_index("ix_github_connection_repos_connection_id", "github_connection_repos", ["connection_id"])
    op.create_index(
        "ux_github_connection_repos_repo", "github_connection_repos", ["connection_id", "github_repo_id"],
        unique=True, postgresql_where=sa.text("github_repo_id IS NOT NULL"),
    )
    op.add_column("repositories", sa.Column(
        "connection_id", sa.BigInteger(), sa.ForeignKey("github_connections.id", ondelete="SET NULL"), nullable=True))
    op.create_index("ix_repositories_connection_id", "repositories", ["connection_id"])
    op.drop_constraint("repositories_discovered_via_check", "repositories", type_="check")
    op.create_check_constraint(
        "repositories_discovered_via_check", "repositories", "discovered_via in ('github_app','manual_pat','connection')",
    )


def downgrade() -> None:
    # Baglantiyla eklenmis repolar eski modelde "manuel" sayilir (kayitli token'lari olmadigi icin taranamazlar).
    op.execute("UPDATE repositories SET discovered_via = 'manual_pat' WHERE discovered_via = 'connection'")
    op.drop_constraint("repositories_discovered_via_check", "repositories", type_="check")
    op.create_check_constraint(
        "repositories_discovered_via_check", "repositories", "discovered_via in ('github_app','manual_pat')",
    )
    op.drop_index("ix_repositories_connection_id", table_name="repositories")
    op.drop_column("repositories", "connection_id")
    op.drop_index("ux_github_connection_repos_repo", table_name="github_connection_repos")
    op.drop_index("ix_github_connection_repos_connection_id", table_name="github_connection_repos")
    op.drop_table("github_connection_repos")
    op.drop_table("github_connections")
