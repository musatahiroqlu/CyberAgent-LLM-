"""Findings: listing, triage updates, AI analysis and verification."""
from __future__ import annotations

import json
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.agent.finding_analyzer import FindingAnalyzer
from app.agent.verification_engine import VerificationEngine
from app.api.deps import get_ollama_client, get_policy
from app.api.serializers import (
    serialize_finding,
    serialize_findings,
)
from app.database.session import get_db
from app.models.entities import (
    Finding,
    VerificationResult,
)
from app.schemas.api import (
    FindingRead,
    FindingUpdate,
    VerificationResultRead,
)
from app.tools.manager import ToolManager

router = APIRouter()

# --- Findings ---

@router.get("/findings", response_model=List[FindingRead])
def list_findings(
    project_id: Optional[int] = None,
    scan_id: Optional[int] = None,
    severity: Optional[str] = None,
    status: Optional[str] = None,
    tool: Optional[str] = None,
    search: Optional[str] = None,
    sort_by: str = "priority",
    db: Session = Depends(get_db),
) -> List[FindingRead]:
    query = db.query(Finding)
    if project_id is not None:
        query = query.filter(Finding.project_id == project_id)
    if scan_id is not None:
        query = query.filter(Finding.scan_id == scan_id)
    if severity:
        query = query.filter(Finding.severity == severity)
    if status:
        query = query.filter(Finding.status == status)
    if tool:
        query = query.filter(Finding.detection_tool == tool)
    if search and search.strip():
        like = f"%{search.strip()}%"
        query = query.filter(
            or_(
                Finding.title.ilike(like),
                Finding.affected_location.ilike(like),
                Finding.cwe_id.ilike(like),
                Finding.technical_explanation.ilike(like),
            )
        )

    if sort_by == "severity":
        query = query.order_by(Finding.priority_score.desc(), Finding.id.desc())
    elif sort_by == "newest":
        query = query.order_by(Finding.created_at.desc())
    else:
        query = query.order_by(Finding.priority_score.desc(), Finding.created_at.desc())

    return serialize_findings(db, query.all())


@router.get("/findings/{finding_id}", response_model=FindingRead)
def get_finding(finding_id: int, db: Session = Depends(get_db)) -> FindingRead:
    finding = db.get(Finding, finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found.")
    return serialize_finding(db, finding)


@router.patch("/findings/{finding_id}", response_model=FindingRead)
def update_finding(finding_id: int, payload: FindingUpdate, db: Session = Depends(get_db)) -> FindingRead:
    finding = db.get(Finding, finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found.")
    if payload.status is not None:
        finding.status = payload.status
    if payload.recommended_remediation is not None:
        finding.recommended_remediation = payload.recommended_remediation
    db.commit()
    db.refresh(finding)
    return serialize_finding(db, finding)


@router.post("/findings/{finding_id}/analyze", response_model=FindingRead)
def analyze_finding_with_ai(finding_id: int, db: Session = Depends(get_db)) -> FindingRead:
    finding = db.get(Finding, finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found.")
    analyzer = FindingAnalyzer(get_ollama_client(db))
    result = analyzer.analyze_finding(
        {
            "title": finding.title,
            "detection_tool": finding.detection_tool,
            "severity": finding.severity,
            "cwe_id": finding.cwe_id,
            "affected_location": finding.affected_location,
            "evidence": finding.evidence,
            "technical_explanation": finding.technical_explanation,
        }
    )
    finding.ai_analysis_json = json.dumps(result, ensure_ascii=False)
    db.commit()
    db.refresh(finding)
    return serialize_finding(db, finding)


@router.get("/findings/{finding_id}/verifications", response_model=List[VerificationResultRead])
def get_finding_verifications(finding_id: int, db: Session = Depends(get_db)) -> List[VerificationResultRead]:
    rows = (
        db.query(VerificationResult)
        .filter(VerificationResult.finding_id == finding_id)
        .order_by(VerificationResult.id.desc())
        .all()
    )
    return [VerificationResultRead.model_validate(r) for r in rows]


@router.post("/findings/{finding_id}/verify", response_model=VerificationResultRead)
def verify_finding(finding_id: int, db: Session = Depends(get_db)) -> VerificationResultRead:
    finding = db.get(Finding, finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found.")
    engine = VerificationEngine(ToolManager(get_policy(db)), get_policy(db))
    vr = engine.verify_finding(db, finding)
    return VerificationResultRead.model_validate(vr)
