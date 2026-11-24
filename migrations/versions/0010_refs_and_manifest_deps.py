"""V3-1: (repo, ref) snapshot boyutu (R2) + lockfile'siz manifest bagimliliklari (R4).

- component_snapshots.ref / findings.ref: mevcut satirlar '@default' (varsayilan
  dal) sayilir -> geriye uyumlu. findings dogal anahtari ref'i de icerir.
- repo_refs: repo basina TAKIP EDILEN ek ref'ler (branch/tag) ve son gorulen SHA.
- manifest_dependencies: lockfile'i olmayan manifest'lerin (package.json,
  requirements.txt sabitlenmemis satirlar) kisit bilgisi (R4 aralik kesisimi).

Revision ID: 0010
Revises: 0009
Create Date: 2026-11-24

"""
from typing import Sequence, Union

import sqlalchemy as sa

from alembic import op

revision: str = "0010"
down_revision: Union[str, None] = "0009"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

DEFAULT_REF = "@default"


def upgrade() -> None:
    op.add_column("component_snapshots", sa.Column("ref", sa.String(255), nullable=False, server_default=DEFAULT_REF))
    op.add_column("findings", sa.Column("ref", sa.String(255), nullable=False, server_default=DEFAULT_REF))
    op.add_column("scan_runs", sa.Column("ref", sa.String(255), nullable=False, server_default=DEFAULT_REF))
    op.drop_constraint("uq_findings_natural_key", "findings", type_="unique")
    op.create_unique_constraint(
        "uq_findings_natural_key", "findings",
        ["repo_id", "ref", "lockfile_path", "purl", "version", "canonical_vulnerability_id"],
    )
    op.create_index("ix_component_snapshots_ref_lookup", "component_snapshots", ["repo_id", "ref", "lockfile_path", "is_current"])

    op.create_table(
        "repo_refs",
        sa.Column("id", sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column("repo_id", sa.BigInteger(), nullable=False),
        sa.Column("ref", sa.String(255), nullable=False),
        sa.Column("kind", sa.String(10), nullable=False),
        sa.Column("last_seen_sha", sa.String(64), nullable=True),
        sa.Column("active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("discovered_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint("repo_id", "ref", name="uq_repo_refs_repo_ref"),
        sa.CheckConstraint("kind in ('branch','tag')", name="repo_refs_kind_check"),
    )

    op.create_table(
        "manifest_dependencies",
        sa.Column("id", sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column("repo_id", sa.BigInteger(), nullable=False),
        sa.Column("ref", sa.String(255), nullable=False, server_default=DEFAULT_REF),
        sa.Column("manifest_path", sa.Text(), nullable=False),
        sa.Column("manifest_blob_sha", sa.String(64), nullable=False),
        sa.Column("scan_run_id", sa.BigInteger(), nullable=False),
        sa.Column("ecosystem", sa.String(30), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("version_constraint", sa.String(200), nullable=False),
        sa.Column("scope", sa.String(20), nullable=False, server_default="unknown"),
        sa.Column("is_current", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_manifest_deps_current", "manifest_dependencies", ["repo_id", "ref", "manifest_path", "is_current"])


def downgrade() -> None:
    op.drop_table("manifest_dependencies")
    op.drop_table("repo_refs")
    op.drop_index("ix_component_snapshots_ref_lookup", table_name="component_snapshots")
    op.drop_constraint("uq_findings_natural_key", "findings", type_="unique")
    op.create_unique_constraint(
        "uq_findings_natural_key", "findings",
        ["repo_id", "lockfile_path", "purl", "version", "canonical_vulnerability_id"],
    )
    op.drop_column("scan_runs", "ref")
    op.drop_column("findings", "ref")
    op.drop_column("component_snapshots", "ref")
