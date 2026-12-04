"""V3-3: sunucu (host) OS CVE taramasi (S1-S7).

- hosts: sunucu envanteri (SSH ozel anahtari DEGIL; yalniz credential_ref + pinli host key).
- host_scans: toplama + eslestirme turu (raw cikti islenince NULL; kalici envanter sbom_gz).
- host_findings / host_finding_events: host basina bulgu + olay gecmisi.
- image_findings.fix_note (ortak not alani); scan_runs.run_type'a 'host_scan'.

Tamamen ek. Downgrade yalniz yeni tablolari/sutunu siler ve CHECK'i eski haline getirir.

Revision ID: 0012
Revises: 0011
Create Date: 2026-11-24

"""
from typing import Sequence, Union

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

from alembic import op

revision: str = "0012"
down_revision: Union[str, None] = "0011"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_RUN_TYPES_NEW = "run_type in ('extraction','immediate_match','daily_match','secret_scan','image_scan','host_scan')"
_RUN_TYPES_OLD = "run_type in ('extraction','immediate_match','daily_match','secret_scan','image_scan')"


def _findings_columns():
    return [
        sa.Column("id", sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column("host_id", sa.BigInteger(), nullable=False),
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
        sa.Column("fix_note", sa.String(50), nullable=True),
        sa.Column("lifecycle_status", sa.String(20), nullable=False, server_default="OPEN"),
        sa.Column("resolved_reason", sa.String(50), nullable=True),
        sa.Column("baseline", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_scan_run_id", sa.BigInteger(), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    ]


def upgrade() -> None:
    op.add_column("image_findings", sa.Column("fix_note", sa.String(50), nullable=True))
    op.drop_constraint("scan_runs_run_type_check", "scan_runs", type_="check")
    op.create_check_constraint("scan_runs_run_type_check", "scan_runs", _RUN_TYPES_NEW)

    op.create_table(
        "hosts",
        sa.Column("id", sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column("hostname", sa.String(255), nullable=False, unique=True),
        sa.Column("ip", sa.String(64), nullable=False),
        sa.Column("ssh_port", sa.Integer(), nullable=False, server_default="22"),
        sa.Column("ssh_user", sa.String(64), nullable=False),
        sa.Column("credential_ref", sa.String(64), nullable=False),
        sa.Column("host_key", sa.Text(), nullable=False),
        sa.Column("host_key_fingerprint", sa.String(100), nullable=False),
        sa.Column("environment", sa.String(10), nullable=False, server_default="nonprod"),
        sa.Column("owner", sa.String(255), nullable=True),
        sa.Column("scan_frequency_hours", sa.Integer(), nullable=False, server_default="24"),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("os_id", sa.String(40), nullable=True),
        sa.Column("os_version_id", sa.String(30), nullable=True),
        sa.Column("os_pretty", sa.String(100), nullable=True),
        sa.Column("kernel", sa.String(100), nullable=True),
        sa.Column("eosl", sa.Boolean(), nullable=True),
        sa.Column("last_collect_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_collect_status", sa.String(20), nullable=True),
        sa.Column("last_collect_error", sa.String(300), nullable=True),
        sa.Column("last_success_scan_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("environment in ('prod','nonprod')", name="hosts_environment_check"),
        sa.CheckConstraint("ssh_port between 1 and 65535", name="hosts_port_check"),
    )

    op.create_table(
        "host_scans",
        sa.Column("id", sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column("host_id", sa.BigInteger(), nullable=False),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("raw_output", sa.Text(), nullable=True),
        sa.Column("raw_bytes", sa.Integer(), nullable=True),
        sa.Column("error", sa.String(300), nullable=True),
        sa.Column("package_count", sa.Integer(), nullable=True),
        sa.Column("ignored_kernel_count", sa.Integer(), nullable=True),
        sa.Column("third_party_count", sa.Integer(), nullable=True),
        sa.Column("third_party_packages", JSONB(), nullable=True),
        sa.Column("sbom_gz", sa.LargeBinary(), nullable=True),
        sa.Column("details", JSONB(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_matched_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_match_db_as_of", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("status in ('collected','success','partial','failed','collect_failed')", name="host_scans_status_check"),
    )
    op.create_index("ix_host_scans_host", "host_scans", ["host_id", "id"])

    op.create_table(
        "host_findings",
        *_findings_columns(),
        sa.UniqueConstraint("host_id", "pkg_key", "version", "canonical_vulnerability_id", name="uq_host_findings_key"),
        sa.CheckConstraint(
            "lifecycle_status in ('OPEN','IN_PROGRESS','RESOLVED','REOPENED','FALSE_POSITIVE','NOT_AFFECTED','ACCEPTED_RISK')",
            name="host_findings_lifecycle_check",
        ),
        sa.CheckConstraint("fix_status in ('PATCH_AVAILABLE','NO_FIX_YET','FIX_UNKNOWN','WONT_FIX')", name="host_findings_fix_check"),
    )
    op.create_index("ix_host_findings_host_status", "host_findings", ["host_id", "lifecycle_status"])
    op.create_index("ix_host_findings_vuln", "host_findings", ["canonical_vulnerability_id"])

    op.create_table(
        "host_finding_events",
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
    op.drop_table("host_finding_events")
    op.drop_index("ix_host_findings_vuln", table_name="host_findings")
    op.drop_index("ix_host_findings_host_status", table_name="host_findings")
    op.drop_table("host_findings")
    op.drop_index("ix_host_scans_host", table_name="host_scans")
    op.drop_table("host_scans")
    op.drop_table("hosts")
    op.execute("DELETE FROM scan_runs WHERE run_type = 'host_scan'")
    op.drop_constraint("scan_runs_run_type_check", "scan_runs", type_="check")
    op.create_check_constraint("scan_runs_run_type_check", "scan_runs", _RUN_TYPES_OLD)
    op.drop_column("image_findings", "fix_note")
