"""REST API endpoints for Stage 4: External Security Scanning."""
from __future__ import annotations

import json
from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.entities import ExternalFinding, ExternalScanRun, ExternalTarget
from app.security.external_validator import ExternalTargetValidationError
from app.services.external_scanner import (
    SCAN_PROFILES,
    ExternalScanConflictError,
    external_scanner,
)

router = APIRouter(prefix="/api/external-scans", tags=["external-scans"])


class ExternalScanStartRequest(BaseModel):
    profile: str
    active_confirmed: bool = False


def _serialize_finding(f: ExternalFinding) -> Dict[str, Any]:
    return {
        "id": f.id,
        "scan_id": f.scan_id,
        "target_id": f.target_id,
        "title": f.title,
        "description": f.description,
        "severity": f.severity,
        "confidence": f.confidence,
        "affected_asset": f.affected_asset,
        "evidence": f.evidence,
        "source_tool": f.source_tool,
        "cwe_id": f.cwe_id,
        "owasp_category": f.owasp_category,
        "recommendation": f.recommendation,
        "detected_at": f.detected_at.isoformat() if f.detected_at else None,
    }


def _serialize_run(db: Session, run: ExternalScanRun, include_findings: bool = False) -> Dict[str, Any]:
    data: Dict[str, Any] = {
        "id": run.id,
        "target_id": run.target_id,
        "profile": run.profile,
        "status": run.status,
        "current_stage": run.current_stage,
        "active_tool": run.active_tool,
        "active_confirmed": run.active_confirmed,
        "selected_tools": json.loads(run.selected_tools_json or "[]"),
        "findings_count": run.findings_count,
        "log_output": run.log_output,
        "error_message": run.error_message,
        "started_at": run.started_at.isoformat() if run.started_at else None,
        "completed_at": run.completed_at.isoformat() if run.completed_at else None,
        "duration_seconds": run.duration_seconds,
        "created_at": run.created_at.isoformat() if run.created_at else None,
    }
    if include_findings:
        rows = (
            db.query(ExternalFinding)
            .filter(ExternalFinding.scan_id == run.id)
            .order_by(ExternalFinding.id.asc())
            .all()
        )
        data["findings"] = [_serialize_finding(r) for r in rows]
    return data


@router.get("/profiles")
def list_scan_profiles() -> Dict[str, Any]:
    return SCAN_PROFILES


@router.post("/{target_id}/start", status_code=201)
def start_external_scan(
    target_id: int, payload: ExternalScanStartRequest, db: Session = Depends(get_db)
) -> Dict[str, Any]:
    target = db.get(ExternalTarget, target_id)
    if not target:
        raise HTTPException(status_code=404, detail="External target not found.")
    try:
        run = external_scanner.start_scan(
            db,
            target=target,
            profile=payload.profile,
            active_confirmed=payload.active_confirmed,
        )
    except ExternalScanConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ExternalTargetValidationError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    return _serialize_run(db, run, include_findings=False)


@router.post("/{scan_id}/stop")
def stop_external_scan(scan_id: int) -> Dict[str, Any]:
    return {"scan_id": scan_id, "stop_requested": external_scanner.request_stop(scan_id)}


@router.get("/{target_id}/history")
def list_target_external_scans(target_id: int, db: Session = Depends(get_db)) -> List[Dict[str, Any]]:
    rows = (
        db.query(ExternalScanRun)
        .filter(ExternalScanRun.target_id == target_id)
        .order_by(ExternalScanRun.id.desc())
        .limit(20)
        .all()
    )
    return [_serialize_run(db, r, include_findings=False) for r in rows]


@router.get("/run/{scan_id}")
def get_external_scan_run(scan_id: int, db: Session = Depends(get_db)) -> Dict[str, Any]:
    run = db.get(ExternalScanRun, scan_id)
    if not run:
        raise HTTPException(status_code=404, detail="External scan not found.")
    return _serialize_run(db, run, include_findings=True)
