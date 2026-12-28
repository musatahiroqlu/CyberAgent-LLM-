"""Remediation proposals: generate, approve/apply, reject and roll back."""
from __future__ import annotations

from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.agent.ollama_client import OllamaError
from app.agent.remediation_engine import RemediationEngine
from app.api.deps import get_ollama_client, get_policy
from app.database.session import get_db
from app.models.entities import (
    Finding,
    RemediationProposal,
)
from app.schemas.api import (
    RemediationDecisionRequest,
    RemediationGenerateRequest,
    RemediationProposalRead,
)
from app.security.policy import SecurityPolicyError

router = APIRouter()

# --- Remediation ---

@router.get("/remediation/proposals", response_model=List[RemediationProposalRead])
def list_remediation_proposals(
    finding_id: Optional[int] = None, db: Session = Depends(get_db)
) -> List[RemediationProposalRead]:
    query = db.query(RemediationProposal)
    if finding_id is not None:
        query = query.filter(RemediationProposal.finding_id == finding_id)
    rows = query.order_by(RemediationProposal.created_at.desc()).all()
    return [RemediationProposalRead.model_validate(r) for r in rows]


@router.post("/remediation/propose", response_model=RemediationProposalRead, status_code=201)
def propose_remediation(payload: RemediationGenerateRequest, db: Session = Depends(get_db)) -> RemediationProposalRead:
    finding = db.get(Finding, payload.finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found.")
    engine = RemediationEngine(get_ollama_client(db), get_policy(db))
    try:
        proposal = engine.generate_proposal(db, finding)
    except SecurityPolicyError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except OllamaError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return RemediationProposalRead.model_validate(proposal)


@router.post("/remediation/proposals/{proposal_id}/decide", response_model=RemediationProposalRead)
def decide_remediation(
    proposal_id: int, payload: RemediationDecisionRequest, db: Session = Depends(get_db)
) -> RemediationProposalRead:
    proposal = db.get(RemediationProposal, proposal_id)
    if not proposal:
        raise HTTPException(status_code=404, detail="Remediation proposal not found.")
    engine = RemediationEngine(get_ollama_client(db), get_policy(db))
    try:
        updated = engine.decide_and_apply(
            db, proposal, approved=payload.approved, reason=payload.reason
        )
    except SecurityPolicyError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    return RemediationProposalRead.model_validate(updated)


@router.post("/remediation/proposals/{proposal_id}/rollback", response_model=RemediationProposalRead)
def rollback_remediation(proposal_id: int, db: Session = Depends(get_db)) -> RemediationProposalRead:
    proposal = db.get(RemediationProposal, proposal_id)
    if not proposal:
        raise HTTPException(status_code=404, detail="Remediation proposal not found.")
    engine = RemediationEngine(get_ollama_client(db), get_policy(db))
    try:
        updated = engine.rollback(db, proposal)
    except SecurityPolicyError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    return RemediationProposalRead.model_validate(updated)
