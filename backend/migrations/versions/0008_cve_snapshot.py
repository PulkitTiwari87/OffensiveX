"""CVE snapshot tables (ADR-029, docs/security/version-cve-matching.md 4.2)

Reference data loaded by `python -m offensivex.admin import-cve-data`. Purely
additive. Downgrading drops the imported data; import it again after upgrading.

Revision ID: 0008_cve_snapshot
Revises: 0007_cloud_scope
Create Date: 2026-11-27

"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision: str = "0008_cve_snapshot"
down_revision: str | None = "0007_cloud_scope"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "cve_snapshots",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column(
            "imported_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("source_files", JSONB, nullable=False),
        sa.Column("record_count", sa.Integer, nullable=False),
        sa.Column("range_count", sa.Integer, nullable=False),
        sa.Column("product_counts", JSONB, nullable=False),
    )
    op.create_table(
        "cve_records",
        sa.Column("cve_id", sa.String(50), primary_key=True),
        sa.Column(
            "snapshot_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("cve_snapshots.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("description", sa.Text, nullable=False),
        sa.Column("cwe", sa.String(50), nullable=True),
        sa.Column("cvss_vector", sa.String(100), nullable=True),
        sa.Column("cvss_score", sa.Float, nullable=True),
    )
    op.create_table(
        "cve_product_ranges",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column(
            "cve_id",
            sa.String(50),
            sa.ForeignKey("cve_records.cve_id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("product", sa.String(50), nullable=False),
        sa.Column("exact", sa.String(100), nullable=True),
        sa.Column("start_including", sa.String(100), nullable=True),
        sa.Column("start_excluding", sa.String(100), nullable=True),
        sa.Column("end_including", sa.String(100), nullable=True),
        sa.Column("end_excluding", sa.String(100), nullable=True),
        sa.Column("unchecked_reason", sa.String(100), nullable=True),
    )
    op.create_index("ix_cve_product_ranges_product", "cve_product_ranges", ["product"])
    # Without this, replacing a snapshot scans every range once per deleted record.
    op.create_index("ix_cve_product_ranges_cve_id", "cve_product_ranges", ["cve_id"])


def downgrade() -> None:
    op.drop_table("cve_product_ranges")
    op.drop_table("cve_records")
    op.drop_table("cve_snapshots")
