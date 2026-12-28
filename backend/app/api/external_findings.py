"""External-scan findings: listing, triage status and AI analysis."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.agent.finding_analyzer import FindingAnalyzer
from app.api.deps import get_ollama_client
from app.database.session import get_db
from app.models.entities import ExternalFinding
from app.schemas.api import ExternalFindingRead, ExternalFindingUpdate
from app.services import external_findings as ext

router = APIRouter()


def _read(db: Session, row: ExternalFinding) -> ExternalFindingRead:
    return ExternalFindingRead(**ext.serialize(db, [row])[0])


def _get(db: Session, finding_id: int) -> ExternalFinding:
    row = db.get(ExternalFinding, finding_id)
    if not row:
        raise HTTPException(status_code=404, detail="External finding not found.")
    return row


@router.get("/external-findings", response_model=List[ExternalFindingRead])
def list_external_findings(
    target_id: Optional[int] = None,
    scan_id: Optional[int] = None,
    severity: Optional[str] = None,
    status: Optional[str] = None,
    tool: Optional[str] = None,
    search: Optional[str] = None,
    latest_only: bool = True,
    db: Session = Depends(get_db),
) -> List[ExternalFindingRead]:
    """Findings of each target's latest finished run by default; pass scan_id for one run."""
    q = ext.scoped_query(db, target_id=target_id, scan_id=scan_id, latest_only=latest_only)
    if severity:
        q = q.filter(ExternalFinding.severity == severity)
    if status:
        q = q.filter(ExternalFinding.status == status)
    if tool:
        q = q.filter(ExternalFinding.source_tool == tool)
    if search and search.strip():
        like = f"%{search.strip()}%"
        q = q.filter(
            or_(
                ExternalFinding.title.ilike(like),
                ExternalFinding.affected_asset.ilike(like),
                ExternalFinding.cwe_id.ilike(like),
                ExternalFinding.description.ilike(like),
            )
        )
    rows = ext.order_by_priority(q).all()
    return [ExternalFindingRead(**d) for d in ext.serialize(db, rows)]


@router.get("/external-findings/{finding_id}", response_model=ExternalFindingRead)
def get_external_finding(finding_id: int, db: Session = Depends(get_db)) -> ExternalFindingRead:
    return _read(db, _get(db, finding_id))


@router.patch("/external-findings/{finding_id}", response_model=ExternalFindingRead)
def update_external_finding(
    finding_id: int, payload: ExternalFindingUpdate, db: Session = Depends(get_db)
) -> ExternalFindingRead:
    row = _get(db, finding_id)
    if payload.status is not None:
        row.status = payload.status
        row.updated_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(row)
    return _read(db, row)


@router.post("/external-findings/{finding_id}/analyze", response_model=ExternalFindingRead)
def analyze_external_finding(finding_id: int, db: Session = Depends(get_db)) -> ExternalFindingRead:
    row = _get(db, finding_id)
    ext.triage(FindingAnalyzer(get_ollama_client(db)), row)
    row.updated_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(row)
    return _read(db, row)
