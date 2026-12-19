"""REST API endpoints for Stage 5: AI-Powered Security Analysis and Intelligence."""
from __future__ import annotations

import json
from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.agent.finding_analyzer import FindingAnalyzer
from app.agent.ollama_client import OllamaClient, OllamaError
from app.core.config import settings
from app.database.session import get_db
from app.models.entities import Finding, FindingAIAnalysis
from app.services.audit import record_audit_event
from app.services.settings_service import get_setting

router = APIRouter(prefix="/api/ai", tags=["ai-analysis"])

_MAX_BATCH_SIZE = 5


class BatchAnalyzeRequest(BaseModel):
    finding_ids: List[int] = Field(..., min_length=1, max_length=_MAX_BATCH_SIZE)


def _get_active_ollama(db: Session) -> OllamaClient:
    base_url = get_setting(db, "ollama_base_url", settings.ollama_base_url)
    model = get_setting(db, "ollama_default_model", "")
    return OllamaClient(base_url=base_url, model=model)


def _serialize_analysis(row: FindingAIAnalysis) -> Dict[str, Any]:
    return {
        "id": row.id,
        "finding_id": row.finding_id,
        "model_used": row.model_used,
        "status": row.status,
        "ai_severity": row.ai_severity,
        "priority_score": row.priority_score,
        "priority_category": row.priority_category,
        "confidence_score": row.confidence_score,
        "false_positive_status": row.false_positive_status,
        "analysis": json.loads(row.analysis_json or "{}"),
        "error_message": row.error_message,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


def _run_analysis_for_finding(db: Session, finding: Finding, client: OllamaClient) -> FindingAIAnalysis:
    analyzer = FindingAnalyzer(client)
    payload = {
        "title": finding.title,
        "detection_tool": finding.detection_tool,
        "severity": finding.severity,
        "cwe_id": finding.cwe_id,
        "owasp_category": finding.owasp_category,
        "affected_location": finding.affected_location,
        "evidence": finding.evidence,
        "technical_explanation": finding.technical_explanation,
    }
    try:
        result = analyzer.analyze_finding_comprehensive(payload)
        fp = result.get("false_positive_assessment") or {}
        row = FindingAIAnalysis(
            finding_id=finding.id,
            model_used=client.model,
            status="completed",
            ai_severity=result.get("ai_severity"),
            priority_score=result.get("priority_score"),
            priority_category=result.get("priority_category"),
            confidence_score=fp.get("confidence_score"),
            false_positive_status=fp.get("status", "Needs Verification"),
            analysis_json=json.dumps(result, ensure_ascii=False),
        )
        # Keep original finding.severity and finding.evidence intact; only update ai_analysis_json
        finding.ai_analysis_json = json.dumps(result, ensure_ascii=False)
        db.add(row)
        db.commit()
        db.refresh(row)
        record_audit_event(
            db,
            event_type="ai_finding_analyzed",
            target=f"finding:{finding.id}",
            status="success",
            actor="agent",
            details={"model": client.model, "ai_severity": row.ai_severity, "fp_status": row.false_positive_status},
        )
        return row
    except OllamaError as exc:
        row = FindingAIAnalysis(
            finding_id=finding.id,
            model_used=client.model or "none",
            status="failed",
            error_message=str(exc),
        )
        db.add(row)
        db.commit()
        db.refresh(row)
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.get("/overview")
def get_ai_overview(db: Session = Depends(get_db)) -> Dict[str, Any]:
    """Return AI Analysis Overview metrics for the Dashboard."""
    rows = db.query(FindingAIAnalysis).filter(FindingAIAnalysis.status == "completed").order_by(FindingAIAnalysis.id.desc()).all()
    latest_by_finding: Dict[int, FindingAIAnalysis] = {}
    for r in rows:
        if r.finding_id not in latest_by_finding:
            latest_by_finding[r.finding_id] = r

    vals = list(latest_by_finding.values())
    return {
        "total_analyzed": len(vals),
        "needs_verification": sum(1 for r in vals if r.false_positive_status == "Needs Verification"),
        "likely_true_positives": sum(1 for r in vals if r.false_positive_status == "Likely True Positive"),
        "likely_false_positives": sum(1 for r in vals if r.false_positive_status == "Likely False Positive"),
        "high_priority_count": sum(1 for r in vals if (r.priority_score or 0) >= 70.0),
    }


@router.post("/analyze/batch")
def analyze_batch(payload: BatchAnalyzeRequest, db: Session = Depends(get_db)) -> Dict[str, Any]:
    client = _get_active_ollama(db)
    if not client.model:
        raise HTTPException(status_code=400, detail="No Ollama model selected in Settings.")

    results: List[Dict[str, Any]] = []
    for fid in payload.finding_ids[:_MAX_BATCH_SIZE]:
        finding = db.get(Finding, fid)
        if not finding:
            results.append({"finding_id": fid, "status": "not_found"})
            continue
        row = _run_analysis_for_finding(db, finding, client)
        results.append(_serialize_analysis(row))
    return {"count": len(results), "results": results}


@router.post("/analyze/{finding_id}")
def analyze_single_finding(finding_id: int, db: Session = Depends(get_db)) -> Dict[str, Any]:
    finding = db.get(Finding, finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found.")
    client = _get_active_ollama(db)
    if not client.model:
        raise HTTPException(status_code=400, detail="No Ollama model selected in Settings.")
    row = _run_analysis_for_finding(db, finding, client)
    return _serialize_analysis(row)


@router.get("/analysis/{finding_id}")
def get_latest_analysis(finding_id: int, db: Session = Depends(get_db)) -> Dict[str, Any]:
    row = (
        db.query(FindingAIAnalysis)
        .filter(FindingAIAnalysis.finding_id == finding_id)
        .order_by(FindingAIAnalysis.id.desc())
        .first()
    )
    if not row:
        return {"finding_id": finding_id, "has_analysis": False, "analysis": None}
    return {"finding_id": finding_id, "has_analysis": True, "analysis": _serialize_analysis(row)}


@router.get("/analysis/{finding_id}/history")
def get_analysis_history(finding_id: int, db: Session = Depends(get_db)) -> List[Dict[str, Any]]:
    rows = (
        db.query(FindingAIAnalysis)
        .filter(FindingAIAnalysis.finding_id == finding_id)
        .order_by(FindingAIAnalysis.id.desc())
        .limit(20)
        .all()
    )
    return [_serialize_analysis(r) for r in rows]
