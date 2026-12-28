"""Health, dashboard, workspace browsing, tools, Ollama models, settings and audit log."""
from __future__ import annotations

import json
from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.agent.ollama_client import OllamaClient, OllamaError
from app.agent.orchestrator import orchestrator
from app.api.deps import get_ollama_client, get_policy
from app.api.serializers import serialize_findings, serialize_scans
from app.core.config import settings
from app.database.session import get_db
from app.models.entities import (
    AuditLog,
    ExternalFinding,
    ExternalScanRun,
    Finding,
    Project,
    Scan,
    ToolInventory,
)
from app.schemas.api import (
    ExternalFindingRead,
    OllamaModelInfo,
    OllamaStatusRead,
    SelectedModelRead,
    SelectedModelUpdate,
    SettingsUpdateRequest,
    ToolStatusRead,
)
from app.services import external_findings as ext
from app.services.audit import record_audit_event
from app.services.settings_service import get_all_settings, get_setting, set_setting
from app.tools.manager import ToolManager

router = APIRouter()

# --- Health & Dashboard ---

@router.get("/health")
def health_check(db: Session = Depends(get_db)) -> Dict[str, Any]:
    return {
        "status": "ok",
        "app": settings.app_name,
        "version": settings.app_version,
        "active_scan_id": orchestrator.get_active_scan_id(),
    }


@router.get("/dashboard")
def get_dashboard(db: Session = Depends(get_db)) -> Dict[str, Any]:
    local_scans = db.query(func.count(Scan.id)).scalar() or 0
    external_scans = db.query(func.count(ExternalScanRun.id)).scalar() or 0
    total_scans = local_scans + external_scans
    total_projects = db.query(func.count(Project.id)).scalar() or 0
    local_findings = db.query(func.count(Finding.id)).scalar() or 0
    # External findings count once, as on /findings: the current finding of each target.
    current = ext.current_finding_ids(db)
    external_findings = db.query(func.count(ExternalFinding.id)).filter(ExternalFinding.id.in_(current)).scalar() or 0

    # Count open findings per severity in SQL instead of loading every row.
    closed = ["fixed", "false_positive"]
    sev_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0}
    local_rows = (
        db.query(Finding.severity, func.count(Finding.id))
        .filter(Finding.status.notin_(closed))
        .group_by(Finding.severity)
        .all()
    )
    external_rows = (
        db.query(ExternalFinding.severity, func.count(ExternalFinding.id))
        .filter(ExternalFinding.id.in_(current), ExternalFinding.status.notin_(closed))
        .group_by(ExternalFinding.severity)
        .all()
    )
    local_open = sum(int(c) for _, c in local_rows)
    external_open = sum(int(c) for _, c in external_rows)
    open_total = local_open + external_open
    for severity, count in [*local_rows, *external_rows]:
        if severity in sev_counts:
            sev_counts[severity] += int(count)

    penalty = (
        sev_counts["Critical"] * 25
        + sev_counts["High"] * 15
        + sev_counts["Medium"] * 7
        + sev_counts["Low"] * 2
    )
    posture_score = max(0, 100 - min(100, penalty)) if total_scans > 0 else None

    recent_scans = db.query(Scan).order_by(Scan.created_at.desc()).limit(6).all()
    latest_findings = db.query(Finding).order_by(Finding.created_at.desc()).limit(8).all()
    latest_external = (
        db.query(ExternalFinding)
        .filter(ExternalFinding.id.in_(current))
        .order_by(ExternalFinding.detected_at.desc(), ExternalFinding.id.desc())
        .limit(8)
        .all()
    )
    tools = db.query(ToolInventory).order_by(ToolInventory.name).all()
    if not tools:
        tm = ToolManager(get_policy(db))
        tools = tm.sync_inventory(db)

    ollama_status = get_ollama_client(db).check_status()

    return {
        "metrics": {
            "total_projects": int(total_projects),
            "total_scans": int(total_scans),
            "local_scans": int(local_scans),
            "external_scans": int(external_scans),
            "total_findings": int(local_findings + external_findings),
            "external_findings": int(external_findings),
            "open_findings": open_total,
            "local_open_findings": local_open,
            "external_open_findings": external_open,
            "critical": sev_counts["Critical"],
            "high": sev_counts["High"],
            "medium": sev_counts["Medium"],
            "low": sev_counts["Low"],
            "informational": sev_counts["Informational"],
            "posture_score": posture_score,
        },
        "severity_distribution": [
            {"name": k, "value": v} for k, v in sev_counts.items()
        ],
        "recent_scans": [s.model_dump(mode="json") for s in serialize_scans(db, recent_scans)],
        "latest_findings": [f.model_dump(mode="json") for f in serialize_findings(db, latest_findings)],
        "latest_external_findings": [
            ExternalFindingRead(**d).model_dump(mode="json") for d in ext.serialize(db, latest_external)
        ],
        "ollama": ollama_status,
        "tools": [ToolStatusRead.model_validate(t).model_dump(mode="json") for t in tools],
        "active_scan_id": orchestrator.get_active_scan_id(),
    }


# --- Workspace browsing helper ---

@router.get("/workspace/directories")
def list_workspace_project_dirs() -> List[Dict[str, str]]:
    """List subdirectories inside agent_workspace/projects for safe selection."""
    settings.projects_dir.mkdir(parents=True, exist_ok=True)
    items = []
    for child in sorted(settings.projects_dir.iterdir()):
        if child.is_dir():
            items.append({"name": child.name, "path": str(child.resolve())})
    return items

# --- Tools & Ollama ---

@router.get("/tools", response_model=List[ToolStatusRead])
def list_tools(refresh: bool = False, db: Session = Depends(get_db)) -> List[ToolStatusRead]:
    rows = db.query(ToolInventory).order_by(ToolInventory.name).all()
    if refresh or not rows:
        tm = ToolManager(get_policy(db))
        rows = tm.sync_inventory(db, refresh=refresh)
    return [ToolStatusRead.model_validate(r) for r in rows]


@router.get("/ollama/status", response_model=OllamaStatusRead)
def ollama_status(db: Session = Depends(get_db)) -> OllamaStatusRead:
    return OllamaStatusRead(**get_ollama_client(db).check_status())


@router.get("/models", response_model=List[OllamaModelInfo])
def list_installed_models(db: Session = Depends(get_db)) -> List[OllamaModelInfo]:
    """Discover locally installed Ollama models via GET /api/tags."""
    client = get_ollama_client(db)
    try:
        return [OllamaModelInfo(**m) for m in client.list_models()]
    except OllamaError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.get("/models/status", response_model=OllamaStatusRead)
def models_status(db: Session = Depends(get_db)) -> OllamaStatusRead:
    """Return Ollama connection status, installed models, and active model availability."""
    return OllamaStatusRead(**get_ollama_client(db).check_status())


@router.get("/models/selected", response_model=SelectedModelRead)
def get_selected_model(db: Session = Depends(get_db)) -> SelectedModelRead:
    """Return the currently selected model and its live availability."""
    status = get_ollama_client(db).check_status()
    return SelectedModelRead(
        selected_model=status["configured_model"],
        base_url=status["base_url"],
        connected=status["connected"],
        model_available=status["model_available"],
        error=status.get("error"),
    )


@router.put("/models/selected", response_model=SelectedModelRead)
def set_selected_model(payload: SelectedModelUpdate, db: Session = Depends(get_db)) -> SelectedModelRead:
    """Validate that the requested model is installed in Ollama, then persist it in SQLite."""
    target_url = (payload.base_url or get_setting(db, "ollama_base_url", settings.ollama_base_url)).strip()
    target_model = payload.model.strip()
    if not target_model:
        raise HTTPException(status_code=400, detail="Model name cannot be empty.")

    client = OllamaClient(base_url=target_url, model=target_model)
    try:
        installed = client.list_models()
    except OllamaError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    available_names = [m["name"] for m in installed]
    if not OllamaClient.model_matches(target_model, available_names):
        raise HTTPException(
            status_code=400,
            detail=f"Model '{target_model}' is not installed in Ollama at {target_url}.",
        )

    if payload.base_url:
        set_setting(db, "ollama_base_url", target_url)
    set_setting(db, "ollama_default_model", target_model)
    record_audit_event(
        db,
        event_type="model_selected",
        target=target_model,
        status="success",
        details={"base_url": target_url},
    )

    return SelectedModelRead(
        selected_model=target_model,
        base_url=target_url,
        connected=True,
        model_available=True,
        error=None,
    )

# --- Settings & Audit Logs ---

@router.get("/settings")
def read_settings(db: Session = Depends(get_db)) -> Dict[str, Any]:
    return get_all_settings(db)


@router.patch("/settings")
def update_settings(payload: SettingsUpdateRequest, db: Session = Depends(get_db)) -> Dict[str, Any]:
    updates = payload.model_dump(exclude_none=True)
    for key, value in updates.items():
        set_setting(db, key, value)
    record_audit_event(db, "settings_updated", status="info", details={"keys": list(updates.keys())})
    return get_all_settings(db)


@router.get("/audit-logs")
def list_audit_logs(limit: int = 100, db: Session = Depends(get_db)) -> List[Dict[str, Any]]:
    rows = db.query(AuditLog).order_by(AuditLog.id.desc()).limit(min(limit, 500)).all()
    return [
        {
            "id": r.id,
            "event_type": r.event_type,
            "actor": r.actor,
            "target": r.target,
            "status": r.status,
            "details": json.loads(r.details_json or "{}"),
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]
