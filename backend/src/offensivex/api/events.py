"""Assessment activity feed: `GET /api/v1/assessments/{id}/events`.

A read-only view over `services.events` (the Phase 7 event log), for the
dashboard's Agent Activity tab. Payloads carry ids, statuses and asset
keys only: no tool requests, responses or prompts.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

from offensivex.api.deps import get_db_session, require_permission
from offensivex.auth.permissions import Permission
from offensivex.services import events as events_service

router = APIRouter(
    prefix="/assessments/{assessment_id}/events",
    tags=["events"],
    dependencies=[Depends(require_permission(Permission.DATA_READ))],
)


class EventResponse(BaseModel):
    type: str
    occurred_at: datetime
    payload: dict[str, Any]

    model_config = {"from_attributes": True}


@router.get("", response_model=list[EventResponse])
def list_events(
    assessment_id: UUID,
    session: Annotated[Session, Depends(get_db_session)],
) -> list[events_service.AssessmentEvent]:
    return events_service.list_assessment_events(session, assessment_id=assessment_id)
