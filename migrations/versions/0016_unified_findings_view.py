"""A4: read-only unified view over repo, image and host findings (K1: separate tables + view).

`all_findings.source_type` = 'repo' | 'image' | 'host'. Disa aktarma ve API icin; yazma yoktur.

Revision ID: 0016
Revises: 0015
Create Date: 2026-12-01

"""
from typing import Sequence, Union

from alembic import op

revision: str = "0016"
down_revision: Union[str, None] = "0015"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_COMMON = (
    "f.package_name::text AS package_name, f.version::text AS version, "
    "f.canonical_vulnerability_id::text AS vulnerability_id, f.aliases, f.severity_cvss_score, f.kev, f.epss_score, "
    "f.fix_status::text AS fix_status, f.fix_version::text AS fix_version, f.lifecycle_status::text AS lifecycle_status, "
    "f.baseline, f.first_seen_at, f.last_seen_at, f.resolved_at"
)

_VIEW = f"""
CREATE VIEW all_findings AS
SELECT 'repo'::text AS source_type, f.id AS finding_id, COALESCE(r.full_name::text, f.repo_id::text) AS asset,
       f.lockfile_path::text AS context, {_COMMON}
  FROM findings f LEFT JOIN repositories r ON r.github_repo_id = f.repo_id
UNION ALL
SELECT 'image'::text, f.id, f.image_digest::text, NULL::text, {_COMMON}
  FROM image_findings f
UNION ALL
SELECT 'host'::text, f.id, COALESCE(h.hostname::text, f.host_id::text), h.environment::text, {_COMMON}
  FROM host_findings f LEFT JOIN hosts h ON h.id = f.host_id
"""


def upgrade() -> None:
    op.execute(_VIEW)


def downgrade() -> None:
    op.execute("DROP VIEW IF EXISTS all_findings")
