"""Attack graph read service — Phase 12.

docs/roadmap/implementation-blueprint.md section 7:
`GET /assessments/{id}/attack-paths`.
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from offensivex.attack_graph.engine import mitre_attack_for
from offensivex.db import models
from offensivex.services.assessments import get_assessment


def list_attack_paths(session: Session, *, assessment_id: UUID) -> list[models.AttackPath]:
    get_assessment(session, assessment_id)  # 404s if the assessment doesn't exist
    return list(
        session.scalars(
            select(models.AttackPath).where(models.AttackPath.assessment_id == assessment_id)
        )
    )


def list_hops(
    session: Session, *, assessment_id: UUID, paths: list[models.AttackPath]
) -> dict[UUID, list[dict[str, Any]]]:
    """Each path's steps, in `edge_ids` order. A step whose edge or node is not
    stored for this assessment is left out, never invented. The asset identifier
    is the stored `canonical_key`, which is redacted before it is written."""
    nodes = {
        node.id: {"node_id": node.id, "asset": key, "access_level": node.access_level}
        for node, key in session.execute(
            select(models.AttackNode, models.Asset.canonical_key)
            .join(models.Asset, models.AttackNode.asset_id == models.Asset.id)
            .where(models.AttackNode.assessment_id == assessment_id)
        )
    }
    edge_ids = {UUID(edge_id) for path in paths for edge_id in path.edge_ids}
    edges = {
        str(edge.id): edge
        for edge in session.scalars(
            select(models.AttackEdge).where(models.AttackEdge.id.in_(edge_ids))
        )
        if edge.src_node_id in nodes and edge.dst_node_id in nodes
    }
    rejected = set(
        session.scalars(
            select(models.Finding.id).where(
                models.Finding.assessment_id == assessment_id,
                models.Finding.status == models.FindingStatus.REJECTED,
            )
        )
    )
    return {
        path.id: [
            {
                "edge_id": edge.id,
                "source": nodes[edge.src_node_id],
                "destination": nodes[edge.dst_node_id],
                "relationship": edge.relationship_type,
                "evidence_level": edge.evidence_level,
                "rule_id": edge.rule_id,
                # A rejected finding supports no technique, even on a stale edge.
                "mitre_attack": [] if edge.cause_id in rejected else mitre_attack_for(edge.rule_id),
                "finding_id": edge.cause_id
                if edge.cause_type is models.AttackEdgeCauseType.FINDING
                else None,
            }
            for edge in (edges.get(edge_id) for edge_id in path.edge_ids)
            if edge is not None
        ]
        for path in paths
    }
