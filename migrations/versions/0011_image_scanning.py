"""V3-2: imaj CVE taramasi (D1, D3-D6).

- images: digest basina tek kayit (envanter = gzip CycloneDX, OS meta, durum).
- repo_image_refs: repodaki Dockerfile/compose FROM/image referanslari (D1).
- image_findings / image_finding_events: digest basina bulgu + olay gecmisi.
- scan_runs.run_type CHECK'ine 'image_scan' eklenir.

Tamamen ek: mevcut tablolarin verisine dokunulmaz. Downgrade yalniz yeni
tablolari siler ve CHECK'i eski haline getirir.

Revision ID: 0011
Revises: 0010
Create Date: 2026-11-24

"""
from typing import Sequence, Union

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

from alembic import op

revision: str = "0011"
down_revision: Union[str, None] = "0010"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

DEFAULT_REF = "@default"


def upgrade() -> None:
    op.add_column("repositories", sa.Column("image_refs_synced_at", sa.DateTime(timezone=True), nullable=True))
    op.drop_constraint("scan_runs_run_type_check", "scan_runs", type_="check")
    op.create_check_constraint(
        "scan_runs_run_type_check", "scan_runs",
        "run_type in ('extraction','immediate_match','daily_match','secret_scan','image_scan')",
    )

    op.create_table(
        "images",
        sa.Column("digest", sa.String(100), primary_key=True),
        sa.Column("status", sa.String(20), nullable=False, server_default="pending"),
        sa.Column("not_assessed_reason", sa.String(100), nullable=True),
        sa.Column("os_family", sa.String(50), nullable=True),
        sa.Column("os_name", sa.String(100), nullable=True),
        sa.Column("eosl", sa.Boolean(), nullable=True),
        sa.Column("size_bytes", sa.BigInteger(), nullable=True),
        sa.Column("component_count", sa.Integer(), nullable=True),
        sa.Column("sbom_gz", sa.LargeBinary(), nullable=True),
        sa.Column("sbom_sha256", sa.String(64), nullable=True),
        sa.Column("pull_attempts", sa.SmallInteger(), nullable=False, server_default="0"),
        sa.Column("last_error", sa.String(300), nullable=True),
        sa.Column("pulled_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_matched_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_match_status", sa.String(20), nullable=True),
        sa.Column("last_match_db_as_of", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("status in ('pending','ready','not_assessed','failed')", name="images_status_check"),
    )

    op.create_table(
        "repo_image_refs",
        sa.Column("id", sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column("repo_id", sa.BigInteger(), nullable=False),
        sa.Column("ref", sa.String(255), nullable=False, server_default=DEFAULT_REF),
        sa.Column("path", sa.Text(), nullable=False),
        sa.Column("blob_sha", sa.String(64), nullable=False),
        sa.Column("kind", sa.String(12), nullable=False),
        sa.Column("line_no", sa.Integer(), nullable=False),
        sa.Column("stage", sa.String(100), nullable=True),
        sa.Column("raw_ref", sa.String(500), nullable=False),
        sa.Column("image_name", sa.String(500), nullable=True),
        sa.Column("status", sa.String(12), nullable=False),
        sa.Column("note", sa.String(200), nullable=True),
        sa.Column("digest", sa.String(100), nullable=True),
        sa.Column("digest_resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("resolve_error", sa.String(300), nullable=True),
        sa.Column("is_current", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("kind in ('dockerfile','compose')", name="repo_image_refs_kind_check"),
        sa.CheckConstraint("status in ('resolved','unresolved')", name="repo_image_refs_status_check"),
    )
    op.create_index("ix_repo_image_refs_repo", "repo_image_refs", ["repo_id", "ref", "is_current"])
    op.create_index("ix_repo_image_refs_digest", "repo_image_refs", ["digest"])

    op.create_table(
        "image_findings",
        sa.Column("id", sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column("image_digest", sa.String(100), nullable=False),
        sa.Column("pkg_key", sa.String(500), nullable=False),
        sa.Column("pkg_class", sa.String(20), nullable=False),
        sa.Column("pkg_type", sa.String(30), nullable=False),
        sa.Column("package_name", sa.String(300), nullable=False),
        sa.Column("version", sa.String(200), nullable=False),
        sa.Column("purl", sa.String(500), nullable=True),
        sa.Column("canonical_vulnerability_id", sa.String(100), nullable=False),
        sa.Column("aliases", JSONB(), nullable=False, server_default="[]"),
        sa.Column("severity_label", sa.String(20), nullable=True),
        sa.Column("severity_cvss_score", sa.Numeric(3, 1), nullable=True),
        sa.Column("severity_cvss_vector", sa.String(200), nullable=True),
        sa.Column("severity_source", sa.String(30), nullable=True),
        sa.Column("data_source", sa.String(50), nullable=True),
        sa.Column("vendor_status", sa.String(30), nullable=True),
        sa.Column("kev", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("kev_added_date", sa.Date(), nullable=True),
        sa.Column("epss_score", sa.Numeric(6, 5), nullable=True),
        sa.Column("epss_percentile", sa.Numeric(6, 5), nullable=True),
        sa.Column("fix_status", sa.String(30), nullable=False, server_default="FIX_UNKNOWN"),
        sa.Column("fix_version", sa.String(200), nullable=True),
        sa.Column("lifecycle_status", sa.String(20), nullable=False, server_default="OPEN"),
        sa.Column("resolved_reason", sa.String(50), nullable=True),
        sa.Column("baseline", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_scan_run_id", sa.BigInteger(), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint("image_digest", "pkg_key", "version", "canonical_vulnerability_id", name="uq_image_findings_key"),
        sa.CheckConstraint(
            "lifecycle_status in ('OPEN','IN_PROGRESS','RESOLVED','REOPENED','FALSE_POSITIVE','NOT_AFFECTED','ACCEPTED_RISK')",
            name="image_findings_lifecycle_check",
        ),
        sa.CheckConstraint(
            "fix_status in ('PATCH_AVAILABLE','NO_FIX_YET','FIX_UNKNOWN','WONT_FIX')", name="image_findings_fix_check"
        ),
    )
    op.create_index("ix_image_findings_digest_status", "image_findings", ["image_digest", "lifecycle_status"])
    op.create_index("ix_image_findings_vuln", "image_findings", ["canonical_vulnerability_id"])

    op.create_table(
        "image_finding_events",
        sa.Column("id", sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column("finding_id", sa.BigInteger(), nullable=False),
        sa.Column("event_type", sa.String(50), nullable=False),
        sa.Column("from_status", sa.String(20), nullable=True),
        sa.Column("to_status", sa.String(20), nullable=True),
        sa.Column("actor", sa.String(100), nullable=False, server_default="system"),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("image_finding_events")
    op.drop_index("ix_image_findings_vuln", table_name="image_findings")
    op.drop_index("ix_image_findings_digest_status", table_name="image_findings")
    op.drop_table("image_findings")
    op.drop_index("ix_repo_image_refs_digest", table_name="repo_image_refs")
    op.drop_index("ix_repo_image_refs_repo", table_name="repo_image_refs")
    op.drop_table("repo_image_refs")
    op.drop_table("images")
    op.drop_column("repositories", "image_refs_synced_at")
    op.execute("DELETE FROM scan_runs WHERE run_type = 'image_scan'")
    op.drop_constraint("scan_runs_run_type_check", "scan_runs", type_="check")
    op.create_check_constraint(
        "scan_runs_run_type_check", "scan_runs",
        "run_type in ('extraction','immediate_match','daily_match','secret_scan')",
    )
