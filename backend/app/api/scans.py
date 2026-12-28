"""Scan planning, execution, comparison and cancellation."""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.agent.orchestrator import ScanAlreadyRunningError, orchestrator
from app.agent.planner import SecurityPlanner
from app.api.deps import get_policy
from app.api.serializers import (
    serialize_findings,
    serialize_scan,
    serialize_scans,
)
from app.database.session import get_db
from app.models.entities import (
    Finding,
    Project,
    Scan,
    Target,
)
from app.schemas.api import (
    ScanCreate,
    ScanRead,
)
from app.security.policy import SecurityPolicyError
from app.tools.manager import ToolManager

router = APIRouter()


def _dump(items):
    return [i.model_dump(mode="json") for i in items]

# --- Scans ---

@router.post("/scans/plan")
def preview_scan_plan(payload: ScanCreate, db: Session = Depends(get_db)) -> Dict[str, Any]:
    project = db.get(Project, payload.project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found.")
    target = db.get(Target, payload.target_id) if payload.target_id else None
    policy = get_policy(db)
    planner = SecurityPlanner(ToolManager(policy), policy)
    target_type = target.target_type if target else ("source_dir" if project.source_path else "local_host")
    target_value = target.value if target else (project.source_path or "127.0.0.1")
    return planner.build_plan(
        categories=payload.categories,
        requested_tools=payload.tools,
        intensity=payload.intensity,
        source_path=project.source_path,
        target_type=target_type,
        target_value=target_value,
        active_scan_approved=payload.active_scan_approved,
    )


@router.get("/scans", response_model=List[ScanRead])
def list_scans(project_id: Optional[int] = None, db: Session = Depends(get_db)) -> List[ScanRead]:
    query = db.query(Scan)
    if project_id is not None:
        query = query.filter(Scan.project_id == project_id)
    rows = query.order_by(Scan.created_at.desc()).all()
    return serialize_scans(db, rows)


@router.post("/scans", response_model=ScanRead, status_code=201)
def create_scan(payload: ScanCreate, db: Session = Depends(get_db)) -> ScanRead:
    project = db.get(Project, payload.project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found.")
    target = db.get(Target, payload.target_id) if payload.target_id else None
    if payload.target_id and (not target or target.project_id != project.id):
        raise HTTPException(status_code=400, detail="Selected target does not belong to this project.")

    try:
        scan = orchestrator.start_scan_async(
            db,
            project=project,
            target=target,
            categories=payload.categories,
            requested_tools=payload.tools,
            intensity=payload.intensity,
            active_scan_approved=payload.active_scan_approved,
            run_ai_analysis=payload.run_ai_analysis,
        )
    except ScanAlreadyRunningError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except SecurityPolicyError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    return serialize_scan(db, scan)


@router.get("/scans/compare")
def compare_scans(
    base_scan_id: int = Query(...),
    target_scan_id: int = Query(...),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    s1 = db.get(Scan, base_scan_id)
    s2 = db.get(Scan, target_scan_id)
    if not s1 or not s2:
        raise HTTPException(status_code=404, detail="One or both scans not found.")

    f1 = {f.fingerprint: f for f in db.query(Finding).filter(Finding.scan_id == base_scan_id).all()}
    f2 = {f.fingerprint: f for f in db.query(Finding).filter(Finding.scan_id == target_scan_id).all()}

    new_fps = set(f2.keys()) - set(f1.keys())
    resolved_fps = set(f1.keys()) - set(f2.keys())
    persisting_fps = set(f1.keys()) & set(f2.keys())

    return {
        "base_scan_id": base_scan_id,
        "target_scan_id": target_scan_id,
        "new_count": len(new_fps),
        "resolved_count": len(resolved_fps),
        "persisting_count": len(persisting_fps),
        "new_findings": _dump(serialize_findings(db, [f2[fp] for fp in sorted(new_fps)])),
        "resolved_findings": _dump(serialize_findings(db, [f1[fp] for fp in sorted(resolved_fps)])),
        "persisting_findings": _dump(serialize_findings(db, [f2[fp] for fp in sorted(persisting_fps)])),
    }


@router.get("/scans/{scan_id}", response_model=ScanRead)
def get_scan(scan_id: int, db: Session = Depends(get_db)) -> ScanRead:
    scan = db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return serialize_scan(db, scan)


@router.post("/scans/{scan_id}/cancel")
def cancel_scan(scan_id: int) -> Dict[str, Any]:
    cancelled = orchestrator.request_cancel(scan_id)
    return {"scan_id": scan_id, "cancel_requested": cancelled}
