"""A3: host finding key (host, vulnerability, source package); matcher engine attribution.

- host_findings: source_package, binary_packages; unique (host_id, canonical_vulnerability_id,
  source_package). Ayni kaynagin ikili paket basina duran eski satirlari BIRLESTIRILIR; olay gecmisi
  hayatta kalan satira tasinir ve 'KEY_MERGED' olayi eklenir.
- host_findings / image_findings: engines, engine_conflict.

Kaynak paket adi sunucunun saklanan son envanterinden (SBOM) okunur; bulunamazsa ikili paket adi kullanilir.

Geriye alma: sutunlar silinir ve eski benzersizlik kisiti geri konur; BIRLESTIRILEN satirlar geri
ayrilamaz (gerekirse yedekten donulur).

Revision ID: 0015
Revises: 0014
Create Date: 2026-12-01

"""
import gzip
import json
from typing import Dict, Sequence, Tuple, Union

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

from alembic import op

revision: str = "0015"
down_revision: Union[str, None] = "0014"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

# Birlestirmede hayatta kalacak satir: en 'canli' durum once.
_PRIORITY = ("IN_PROGRESS", "REOPENED", "OPEN", "ACCEPTED_RISK", "NOT_AFFECTED", "FALSE_POSITIVE", "RESOLVED")


def _source_map(conn, host_id: int) -> Dict[str, Tuple[str, str]]:
    """ikili paket adi -> (kaynak paket, kaynak surum), sunucunun son SBOM'undan."""
    raw = conn.execute(sa.text(
        "SELECT sbom_gz FROM host_scans WHERE host_id = :h AND sbom_gz IS NOT NULL ORDER BY id DESC LIMIT 1"),
        {"h": host_id}).scalar()
    if raw is None:
        return {}
    try:
        doc = json.loads(gzip.decompress(bytes(raw)))
    except (OSError, EOFError, ValueError):
        return {}
    out: Dict[str, Tuple[str, str]] = {}
    for c in doc.get("components") or []:
        props = {str(p.get("name", "")).rsplit(":", 1)[-1]: p.get("value") for p in c.get("properties") or []}
        if props.get("SrcName"):
            version = str(props.get("SrcVersion") or c.get("version") or "")
            if props.get("SrcRelease"):
                version = f"{version}-{props['SrcRelease']}"
            out[str(c.get("name"))] = (str(props["SrcName"]), version)
    return out


def _merge_host_findings(conn) -> None:
    rows = conn.execute(sa.text(
        "SELECT id, host_id, canonical_vulnerability_id, package_name, version, pkg_type, lifecycle_status, "
        "first_seen_at, last_seen_at FROM host_findings ORDER BY host_id, id")).mappings().all()
    maps: Dict[int, Dict[str, Tuple[str, str]]] = {}
    groups: Dict[Tuple[int, str, str], list] = {}
    for r in rows:
        if r["host_id"] not in maps:
            maps[r["host_id"]] = _source_map(conn, r["host_id"])
        source = maps[r["host_id"]].get(r["package_name"], (r["package_name"], ""))[0]
        groups.setdefault((r["host_id"], r["canonical_vulnerability_id"], source[:300]), []).append(r)
    for (host_id, _, source), members in groups.items():
        members.sort(key=lambda r: (_PRIORITY.index(r["lifecycle_status"]), r["id"]))
        survivor, others = members[0], members[1:]
        binaries = sorted({(m["package_name"], m["version"]) for m in members})
        source_version = maps[host_id].get(survivor["package_name"], ("", ""))[1] or survivor["version"]
        for other in others:
            conn.execute(sa.text("UPDATE host_finding_events SET finding_id = :s WHERE finding_id = :o"),
                         {"s": survivor["id"], "o": other["id"]})
            conn.execute(sa.text("DELETE FROM host_findings WHERE id = :o"), {"o": other["id"]})
        conn.execute(sa.text(
            "UPDATE host_findings SET source_package = :src, binary_packages = CAST(:bins AS jsonb), package_name = :src, "
            "version = :ver, pkg_key = :key, purl = NULL, first_seen_at = :first, last_seen_at = :last WHERE id = :id"),
            {"src": source, "bins": json.dumps([{"name": n, "version": v} for n, v in binaries][:100]),
             "ver": source_version[:200], "key": f"src:{survivor['pkg_type']}:{source}"[:500],
             "first": min(m["first_seen_at"] for m in members), "last": max(m["last_seen_at"] for m in members),
             "id": survivor["id"]})
        if others:
            conn.execute(sa.text(
                "INSERT INTO host_finding_events (finding_id, event_type, actor, reason) "
                "VALUES (:f, 'KEY_MERGED', 'migration', :r)"),
                {"f": survivor["id"], "r": f"0015: {len(others)} ikili paket satiri kaynak pakette birlestirildi"})


def upgrade() -> None:
    for table in ("host_findings", "image_findings"):
        op.add_column(table, sa.Column("engines", JSONB(), nullable=False, server_default=sa.text("""'["trivy"]'::jsonb""")))
        op.add_column(table, sa.Column("engine_conflict", sa.String(300), nullable=True))
    op.add_column("host_findings", sa.Column("source_package", sa.String(300), nullable=True))
    op.add_column("host_findings", sa.Column("binary_packages", JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")))
    op.drop_constraint("uq_host_findings_key", "host_findings", type_="unique")
    _merge_host_findings(op.get_bind())
    op.alter_column("host_findings", "source_package", nullable=False)
    op.create_unique_constraint(
        "uq_host_findings_source_key", "host_findings", ["host_id", "canonical_vulnerability_id", "source_package"])


def downgrade() -> None:
    op.drop_constraint("uq_host_findings_source_key", "host_findings", type_="unique")
    op.create_unique_constraint(
        "uq_host_findings_key", "host_findings", ["host_id", "pkg_key", "version", "canonical_vulnerability_id"])
    op.drop_column("host_findings", "binary_packages")
    op.drop_column("host_findings", "source_package")
    for table in ("host_findings", "image_findings"):
        op.drop_column(table, "engine_conflict")
        op.drop_column(table, "engines")
