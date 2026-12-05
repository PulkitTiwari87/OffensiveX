"""Attack Path API — Phase 12.

docs/roadmap/implementation-blueprint.md section 7:
`GET /api/v1/assessments/{id}/attack-paths`.
"""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

from offensivex.api.deps import get_db_session, require_permission
from offensivex.auth.permissions import Permission
from offensivex.db import models
from offensivex.services import attack_graph as attack_graph_service

router = APIRouter(
    prefix="/assessments/{assessment_id}/attack-paths",
    tags=["attack-graph"],
    dependencies=[Depends(require_permission(Permission.DATA_READ))],
)


class HopNode(BaseModel):
    node_id: UUID
    asset: str
    access_level: str


class Hop(BaseModel):
    edge_id: UUID
    source: HopNode
    destination: HopNode
    relationship: models.AttackRelationship
    evidence_level: models.EvidenceLevel
    rule_id: str | None
    finding_id: UUID | None
    mitre_attack: list[str] = []


class AttackPathResponse(BaseModel):
    id: UUID
    entry_node_id: UUID
    target_node_id: UUID
    edge_ids: list
    path_risk: float | None
    evidence_level: models.EvidenceLevel
    rules_version: str | None
    hops: list[Hop] = []

    model_config = {"from_attributes": True}


@router.get("", response_model=list[AttackPathResponse])
def list_attack_paths(
    assessment_id: UUID,
    session: Annotated[Session, Depends(get_db_session)],
) -> list[AttackPathResponse]:
    paths = attack_graph_service.list_attack_paths(session, assessment_id=assessment_id)
    hops = attack_graph_service.list_hops(session, assessment_id=assessment_id, paths=paths)
    return [
        AttackPathResponse.model_validate(path).model_copy(
            update={"hops": [Hop.model_validate(hop) for hop in hops[path.id]]}
        )
        for path in paths
    ]
