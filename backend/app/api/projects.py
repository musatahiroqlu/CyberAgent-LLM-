"""Projects and their registered targets."""
from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session, selectinload

from app.agent.planner import SecurityPlanner
from app.api.deps import get_policy
from app.api.serializers import (
    serialize_project,
    serialize_projects,
)
from app.database.session import get_db
from app.models.entities import (
    Project,
    Target,
)
from app.schemas.api import (
    ProjectCreate,
    ProjectRead,
    ProjectUpdate,
    TargetCreate,
    TargetRead,
)
from app.security.policy import SecurityPolicyError
from app.services.audit import record_audit_event
from app.tools.manager import ToolManager

router = APIRouter()

# --- Projects & Targets ---

@router.get("/projects", response_model=List[ProjectRead])
def list_projects(db: Session = Depends(get_db)) -> List[ProjectRead]:
    rows = db.query(Project).options(selectinload(Project.targets)).order_by(Project.updated_at.desc()).all()
    return serialize_projects(db, rows)


@router.post("/projects", response_model=ProjectRead, status_code=201)
def create_project(payload: ProjectCreate, db: Session = Depends(get_db)) -> ProjectRead:
    if db.query(Project).filter(Project.name == payload.name.strip()).first():
        raise HTTPException(status_code=409, detail="A project with this name already exists.")

    policy = get_policy(db)
    validated_source: Optional[str] = None
    if payload.source_path and payload.source_path.strip():
        try:
            resolved = policy.validate_workspace_path(payload.source_path.strip(), must_exist=True)
            if not resolved.is_dir():
                raise HTTPException(status_code=400, detail="Project source path must be a directory.")
            validated_source = str(resolved)
        except SecurityPolicyError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    planner = SecurityPlanner(ToolManager(policy), policy)
    tech_stack = planner.inspect_project_structure(validated_source) if validated_source else {}

    project = Project(
        name=payload.name.strip(),
        description=payload.description.strip(),
        source_path=validated_source,
        tech_stack_json=json.dumps(tech_stack, ensure_ascii=False),
    )
    db.add(project)
    db.commit()
    db.refresh(project)

    if validated_source:
        db.add(
            Target(
                project_id=project.id,
                name="Source Directory",
                target_type="source_dir",
                value=validated_source,
                authorized=True,
                notes="Automatically registered project source directory.",
            )
        )
        db.commit()
        db.refresh(project)

    record_audit_event(db, "project_created", target=project.name, status="success", details={"project_id": project.id})
    return serialize_project(db, project)


@router.get("/projects/{project_id}", response_model=ProjectRead)
def get_project(project_id: int, db: Session = Depends(get_db)) -> ProjectRead:
    project = db.get(Project, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found.")
    return serialize_project(db, project)


@router.patch("/projects/{project_id}", response_model=ProjectRead)
def update_project(project_id: int, payload: ProjectUpdate, db: Session = Depends(get_db)) -> ProjectRead:
    project = db.get(Project, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found.")
    policy = get_policy(db)
    if payload.name is not None:
        project.name = payload.name.strip()
    if payload.description is not None:
        project.description = payload.description.strip()
    if payload.source_path is not None:
        if payload.source_path.strip():
            try:
                resolved = policy.validate_workspace_path(payload.source_path.strip(), must_exist=True)
            except SecurityPolicyError as exc:
                raise HTTPException(status_code=403, detail=str(exc)) from exc
            project.source_path = str(resolved)
        else:
            project.source_path = None
    db.commit()
    db.refresh(project)
    return serialize_project(db, project)


@router.delete("/projects/{project_id}")
def delete_project(project_id: int, db: Session = Depends(get_db)) -> Dict[str, Any]:
    project = db.get(Project, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found.")
    name = project.name
    db.delete(project)
    db.commit()
    record_audit_event(db, "project_deleted", target=name, status="info", details={"project_id": project_id})
    return {"deleted": True, "id": project_id}


@router.post("/projects/{project_id}/targets", response_model=TargetRead, status_code=201)
def add_target(project_id: int, payload: TargetCreate, db: Session = Depends(get_db)) -> TargetRead:
    project = db.get(Project, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found.")

    policy = get_policy(db)
    try:
        if payload.target_type == "web_app":
            clean_val = policy.validate_target_url(payload.value)
        elif payload.target_type == "local_host":
            clean_val = policy.validate_target_host(payload.value)
        else:
            clean_val = str(policy.validate_workspace_path(payload.value, must_exist=True))
    except SecurityPolicyError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    target = Target(
        project_id=project.id,
        name=payload.name.strip(),
        target_type=payload.target_type,
        value=clean_val,
        authorized=payload.authorized,
        notes=payload.notes.strip(),
    )
    db.add(target)
    db.commit()
    db.refresh(target)
    record_audit_event(db, "target_registered", target=clean_val, status="success", details={"project_id": project.id})
    return TargetRead.model_validate(target)


@router.delete("/targets/{target_id}")
def delete_target(target_id: int, db: Session = Depends(get_db)) -> Dict[str, Any]:
    target = db.get(Target, target_id)
    if not target:
        raise HTTPException(status_code=404, detail="Target not found.")
    db.delete(target)
    db.commit()
    return {"deleted": True, "id": target_id}
