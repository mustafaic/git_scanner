"""A1: executor job queue, raw collections, running image instances, restricted DB role.

- collection_jobs / raw_collections: executor yalniz bunlari gorur (core/db_roles.py).
- image_instances: hostta calisan container -> imaj (kuru envanter).
- hosts: bakim penceresi, elle istek, toplayici/runtime meta verisi.
- host_scans: gate_reason (taban secimi), 'inventory' durumu; raw_output KALDIRILIR.
- repo_image_refs: compose referanslari yeniden ayristirilsin (build: servisleri artik dis registry'ye sorulmaz).

Geriye alma: yeni tablolar/sutunlar silinir, raw_output geri eklenir (icerik geri gelmez).

Revision ID: 0013
Revises: 0012
Create Date: 2026-12-01

"""
from typing import Sequence, Union

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

from alembic import op
from core.db_roles import apply_statements, revert_statements, run_sql

revision: str = "0013"
down_revision: Union[str, None] = "0012"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_STATUS_NEW = "status in ('collected','success','partial','failed','collect_failed','inventory')"
_STATUS_OLD = "status in ('collected','success','partial','failed','collect_failed')"

_HOST_COLUMNS = (
    ("maintenance_window", sa.String(11)),
    ("collect_requested_at", sa.DateTime(timezone=True)),
    ("last_executed_at", sa.DateTime(timezone=True)),
    ("collector_version", sa.Integer()),
    ("runtime", sa.String(10)),
    ("runtime_version", sa.String(100)),
    ("image_inventory_status", sa.String(30)),
    ("image_inventory_at", sa.DateTime(timezone=True)),
)


def _ts(name: str, nullable: bool = False, default: bool = True) -> sa.Column:
    return sa.Column(name, sa.DateTime(timezone=True), nullable=nullable, server_default=sa.func.now() if default else None)


def upgrade() -> None:
    op.create_table(
        "collection_jobs",
        sa.Column("id", sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column("host_id", sa.BigInteger(), nullable=False),
        sa.Column("status", sa.String(12), nullable=False, server_default="pending"),
        sa.Column("reason", sa.String(12), nullable=False, server_default="scheduled"),
        _ts("not_before"),
        sa.Column("maintenance_window", sa.String(11), nullable=True),
        sa.Column("hostname", sa.String(255), nullable=False),
        sa.Column("ip", sa.String(64), nullable=False),
        sa.Column("ssh_port", sa.Integer(), nullable=False),
        sa.Column("ssh_user", sa.String(64), nullable=False),
        sa.Column("credential_ref", sa.String(64), nullable=False),
        sa.Column("host_key", sa.Text(), nullable=False),
        sa.Column("environment", sa.String(10), nullable=False),
        _ts("created_at"),
        _ts("claimed_at", nullable=True, default=False),
        _ts("finished_at", nullable=True, default=False),
        sa.Column("error", sa.String(300), nullable=True),
        sa.CheckConstraint("status in ('pending','running','done','failed','cancelled')", name="collection_jobs_status_check"),
    )
    op.create_index(
        "uq_collection_jobs_active_host", "collection_jobs", ["host_id"], unique=True,
        postgresql_where=sa.text("status in ('pending','running')"),
    )
    op.create_index("ix_collection_jobs_status", "collection_jobs", ["status", "not_before"])

    op.create_table(
        "raw_collections",
        sa.Column("id", sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column("job_id", sa.BigInteger(), nullable=False, unique=True),
        sa.Column("outcome", sa.String(40), nullable=False),
        sa.Column("executed", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("payload", sa.LargeBinary(), nullable=True),
        sa.Column("payload_bytes", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("detail", sa.String(200), nullable=True),
        sa.Column("duration_ms", sa.Integer(), nullable=False, server_default="0"),
        _ts("collected_at"),
        _ts("processed_at", nullable=True, default=False),
        # Ele gecirilmis bir executor DB'ye devasa satir yazip orchestrator bellegini tuketemesin.
        sa.CheckConstraint("payload IS NULL OR octet_length(payload) <= 10485760", name="raw_collections_payload_size_check"),
    )

    op.create_table(
        "image_instances",
        sa.Column("id", sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column("host_id", sa.BigInteger(), nullable=False),
        sa.Column("container_name", sa.String(255), nullable=False),
        sa.Column("runtime", sa.String(10), nullable=False),
        sa.Column("image_ref", sa.String(500), nullable=False),
        sa.Column("image_id", sa.String(80), nullable=False),
        sa.Column("digest_hint", sa.String(80), nullable=True),
        sa.Column("repo_digests", JSONB(), nullable=False, server_default="[]"),
        sa.Column("image_created", sa.String(40), nullable=True),
        sa.Column("os", sa.String(20), nullable=True),
        sa.Column("arch", sa.String(20), nullable=True),
        sa.Column("origin", sa.String(30), nullable=False, server_default="pending"),
        sa.Column("registry_repo", sa.String(500), nullable=True),
        sa.Column("index_digest", sa.String(80), nullable=True),
        sa.Column("platform_digest", sa.String(80), nullable=True),
        sa.Column("config_digest", sa.String(80), nullable=True),
        sa.Column("size_bytes", sa.BigInteger(), nullable=True),
        _ts("origin_checked_at", nullable=True, default=False),
        sa.Column("running", sa.Boolean(), nullable=False, server_default=sa.true()),
        _ts("first_seen_at"),
        _ts("last_seen_at"),
        sa.UniqueConstraint("host_id", "container_name", name="uq_image_instances_host_container"),
    )
    op.create_index("ix_image_instances_digest", "image_instances", ["platform_digest"])

    for name, col_type in _HOST_COLUMNS:
        op.add_column("hosts", sa.Column(name, col_type, nullable=True))

    op.add_column("host_scans", sa.Column("gate_reason", sa.String(60), nullable=True))
    op.execute("UPDATE host_scans SET gate_reason = left(details ->> 'gate_reason', 60) WHERE details ->> 'gate_reason' IS NOT NULL")
    op.drop_constraint("host_scans_status_check", "host_scans", type_="check")
    op.create_check_constraint("host_scans_status_check", "host_scans", _STATUS_NEW)
    # Islenmemis eski ham cikti yeni hatta tasinmaz: tarama 'failed' sayilir (hicbir bulgu kapanmaz).
    op.execute("UPDATE host_scans SET status = 'failed', error = 'superseded_by_0013' WHERE status = 'collected'")
    op.drop_column("host_scans", "raw_output")

    # D6: compose referanslari yeni ayristirici ile yeniden okunsun.
    op.execute("UPDATE repo_image_refs SET blob_sha = 'reparse-0013' WHERE kind = 'compose' AND is_current")
    op.execute(
        "UPDATE repositories SET image_refs_synced_at = NULL WHERE github_repo_id IN "
        "(SELECT repo_id FROM repo_image_refs WHERE kind = 'compose' AND is_current)"
    )

    run_sql(op.get_bind(), apply_statements())


def downgrade() -> None:
    run_sql(op.get_bind(), revert_statements())
    op.add_column("host_scans", sa.Column("raw_output", sa.Text(), nullable=True))
    op.execute("UPDATE host_scans SET status = 'partial' WHERE status = 'inventory'")
    op.drop_constraint("host_scans_status_check", "host_scans", type_="check")
    op.create_check_constraint("host_scans_status_check", "host_scans", _STATUS_OLD)
    op.drop_column("host_scans", "gate_reason")
    for name, _ in reversed(_HOST_COLUMNS):
        op.drop_column("hosts", name)
    op.drop_table("image_instances")
    op.drop_table("raw_collections")
    op.drop_table("collection_jobs")
