"""REST API endpoints for Stage 3: Passive Reconnaissance."""
from __future__ import annotations

import json
from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.entities import ExternalTarget, PassiveReconRun
from app.security.external_validator import ExternalTargetValidationError
from app.services.passive_recon import PassiveReconService

router = APIRouter(prefix="/api/recon", tags=["passive-recon"])


def _serialize_run(run: PassiveReconRun) -> Dict[str, Any]:
    return {
        "id": run.id,
        "target_id": run.target_id,
        "status": run.status,
        "started_at": run.started_at.isoformat() if run.started_at else None,
        "completed_at": run.completed_at.isoformat() if run.completed_at else None,
        "duration_seconds": run.duration_seconds,
        "error_message": run.error_message,
        "dns": json.loads(run.dns_json or "{}"),
        "subdomains": json.loads(run.subdomains_json or "[]"),
        "tls": json.loads(run.tls_json or "{}"),
        "http": json.loads(run.http_json or "{}"),
        "technologies": json.loads(run.tech_json or "[]"),
        "public_web": json.loads(run.public_web_json or "{}"),
    }


@router.post("/{target_id}/start")
def start_passive_recon(target_id: int, db: Session = Depends(get_db)) -> Dict[str, Any]:
    target = db.get(ExternalTarget, target_id)
    if not target:
        raise HTTPException(status_code=404, detail="External target not found.")
    try:
        run = PassiveReconService.run_for_target(db, target)
    except ExternalTargetValidationError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    return _serialize_run(run)


@router.get("/{target_id}/results")
def get_latest_recon_results(target_id: int, db: Session = Depends(get_db)) -> Dict[str, Any]:
    target = db.get(ExternalTarget, target_id)
    if not target:
        raise HTTPException(status_code=404, detail="External target not found.")
    run = (
        db.query(PassiveReconRun)
        .filter(PassiveReconRun.target_id == target_id)
        .order_by(PassiveReconRun.id.desc())
        .first()
    )
    if not run:
        return {"target_id": target_id, "has_results": False, "run": None}
    return {"target_id": target_id, "has_results": True, "run": _serialize_run(run)}


@router.get("/{target_id}/history")
def get_recon_history(target_id: int, db: Session = Depends(get_db)) -> List[Dict[str, Any]]:
    target = db.get(ExternalTarget, target_id)
    if not target:
        raise HTTPException(status_code=404, detail="External target not found.")
    rows = (
        db.query(PassiveReconRun)
        .filter(PassiveReconRun.target_id == target_id)
        .order_by(PassiveReconRun.id.desc())
        .limit(20)
        .all()
    )
    return [_serialize_run(r) for r in rows]


@router.get("/{target_id}/status")
def get_recon_status(target_id: int, db: Session = Depends(get_db)) -> Dict[str, Any]:
    target = db.get(ExternalTarget, target_id)
    if not target:
        raise HTTPException(status_code=404, detail="External target not found.")
    run = (
        db.query(PassiveReconRun)
        .filter(PassiveReconRun.target_id == target_id)
        .order_by(PassiveReconRun.id.desc())
        .first()
    )
    return {
        "target_id": target_id,
        "status": run.status if run else "idle",
        "last_run_id": run.id if run else None,
        "completed_at": run.completed_at.isoformat() if run and run.completed_at else None,
    }
