"""asset type for source trees, their files and local images (ADR-033)

No existing asset type describes a file or an image.

PostgreSQL cannot drop an enum value, so downgrading rebuilds the type. It is
destructive: assets of this type are deleted with their findings, evidence,
observations and graph nodes. Reports already generated are kept.

Older code does not know `source_tree` and `container_image` targets and would
hand their assessments to the LLM agents. So downgrading also cancels their
unfinished assessments (with their agent runs), revokes their approved
authorizations and rejects their pending ones. Upgrading again does not restore
them.

Revision ID: 0010_code_artifact
Revises: 0009_exploit_data
Create Date: 2026-11-27

"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0010_code_artifact"
down_revision: str | None = "0009_exploit_data"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("ALTER TYPE asset_type ADD VALUE IF NOT EXISTS 'code_artifact'")


_LOCAL_TARGETS = "SELECT id FROM targets WHERE type IN ('source_tree', 'container_image')"
_UNFINISHED = (
    "SELECT id FROM assessments WHERE status IN ('pending', 'running') "  # noqa: S608 - constants only
    f"AND target_id IN ({_LOCAL_TARGETS})"
)


def _make_local_targets_unrunnable() -> None:
    # Agent runs first: the selection depends on the assessments' status.
    op.execute(
        "UPDATE agent_runs SET status = 'cancelled', finished_at = now() "  # noqa: S608
        f"WHERE status IN ('queued', 'running') AND assessment_id IN ({_UNFINISHED})"
    )
    op.execute(
        "UPDATE assessments SET status = 'cancelled', finished_at = now() "  # noqa: S608
        f"WHERE id IN ({_UNFINISHED})"
    )
    # And no new assessment can be created from what was approved.
    for before, after in (("approved", "revoked"), ("pending", "rejected")):
        op.execute(
            f"UPDATE authorizations SET status = '{after}' "  # noqa: S608
            f"WHERE status = '{before}' AND target_id IN ({_LOCAL_TARGETS})"
        )


def downgrade() -> None:
    _make_local_targets_unrunnable()
    # Findings do not cascade from assets, so they go first. The text comparison
    # also works when the value was added earlier in this same transaction.
    op.execute(
        "DELETE FROM findings WHERE asset_id IN "
        "(SELECT id FROM assets WHERE asset_type::text = 'code_artifact')"
    )
    op.execute("DELETE FROM assets WHERE asset_type::text = 'code_artifact'")
    op.execute("ALTER TYPE asset_type RENAME TO asset_type_old")
    op.execute(
        "CREATE TYPE asset_type AS ENUM "
        "('host', 'port', 'service', 'application', 'endpoint', 'cloud_resource')"
    )
    op.execute(
        "ALTER TABLE assets ALTER COLUMN asset_type TYPE asset_type "
        "USING asset_type::text::asset_type"
    )
    op.execute("DROP TYPE asset_type_old")
