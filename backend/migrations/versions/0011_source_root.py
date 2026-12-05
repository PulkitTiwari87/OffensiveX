"""bind a source authorization to its root: authorizations.source_root (ADR-033)

The resolved `OFFENSIVEX_SOURCE_ROOT` at submission. Additive and nullable: an
existing source authorization gets no value and then permits nothing, so a new
one must be submitted. Downgrading drops the binding.

Revision ID: 0011_source_root
Revises: 0010_code_artifact
Create Date: 2026-11-27

"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0011_source_root"
down_revision: str | None = "0010_code_artifact"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("authorizations", sa.Column("source_root", sa.Text(), nullable=True))


def downgrade() -> None:
    op.drop_column("authorizations", "source_root")
