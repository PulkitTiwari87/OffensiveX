"""cloud scope: scope_rules.regions (ADR-028)

Adds a nullable region list for `aws_account` scope rules and two CHECKs on the
rule shape. Purely additive: no existing row is changed. The real validation is
offensivex.services.scope; the CHECKs are a database-level backstop.

Downgrading drops the regions, so cloud rules lose their meaning (they then
match nothing, fail-closed).

Revision ID: 0007_cloud_scope
Revises: 0006_scope_rule_ports
Create Date: 2026-11-26

"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0007_cloud_scope"
down_revision: str | None = "0006_scope_rule_ports"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("scope_rules", sa.Column("regions", sa.String(300), nullable=True))
    op.create_check_constraint(
        "ck_scope_rules_regions_shape",
        "scope_rules",
        "regions IS NULL OR (rule_type = 'aws_account' AND regions ~ '^[a-z0-9,-]+$')",
    )
    op.create_check_constraint(
        "ck_scope_rules_aws_account_shape",
        "scope_rules",
        "rule_type <> 'aws_account' OR (pattern ~ '^[0-9]{12}$' AND ports IS NULL "
        "AND (is_exclusion OR regions IS NOT NULL))",
    )


def downgrade() -> None:
    op.drop_constraint("ck_scope_rules_aws_account_shape", "scope_rules", type_="check")
    op.drop_constraint("ck_scope_rules_regions_shape", "scope_rules", type_="check")
    op.drop_column("scope_rules", "regions")
