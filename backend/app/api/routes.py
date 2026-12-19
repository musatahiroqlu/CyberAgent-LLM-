"""REST API endpoints for CyberAgent Local Security Assessment Platform."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import FileResponse
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.agent.finding_analyzer import FindingAnalyzer
from app.agent.ollama_client import OllamaClient, OllamaError
from app.agent.orchestrator import ScanAlreadyRunningError, orchestrator
from app.agent.planner import SecurityPlanner
from app.agent.remediation_engine import RemediationEngine
from app.agent.verification_engine import VerificationEngine
from app.core.config import settings
from app.database.session import get_db
from app.models.entities import (
    AuditLog,
    Finding,
    Project,
    RemediationProposal,
    Scan,
    ScanTask,
    Target,
    ToolInventory,
    VerificationResult,
)
from app.reports.generator import build_report_payload, generate_report_file
from app.schemas.api import (
    AnalystChatRequest,
    AnalystChatResponse,
    FindingRead,
    FindingUpdate,
    OllamaModelInfo,
    OllamaStatusRead,
    ProjectCreate,
    ProjectRead,
    ProjectUpdate,
    RemediationDecisionRequest,
    RemediationGenerateRequest,
    RemediationProposalRead,
    ReportCreateRequest,
    ScanCreate,
    ScanRead,
    ScanTaskRead,
    SelectedModelRead,
    SelectedModelUpdate,
    SettingsUpdateRequest,
    TargetCreate,
    TargetRead,
    ToolStatusRead,
    VerificationResultRead,
)
from app.security.policy import SecurityPolicyError, SecurityPolicyManager
from app.security.redactor import redact_text
from app.services.audit import record_audit_event
from app.services.settings_service import get_all_settings, get_setting, set_setting
from app.tools.manager import ToolManager

router = APIRouter(prefix="/api")


def _serialize_project(db: Session, p: Project) -> ProjectRead:
    scans_count = db.query(func.count(Scan.id)).filter(Scan.project_id == p.id).scalar() or 0
    findings_count = db.query(func.count(Finding.id)).filter(Finding.project_id == p.id).scalar() or 0
    return ProjectRead(
        id=p.id,
        name=p.name,
        description=p.description,
        source_path=p.source_path,
        tech_stack=json.loads(p.tech_stack_json or "{}"),
        created_at=p.created_at,
        updated_at=p.updated_at,
        targets=[TargetRead.model_validate(t) for t in p.targets],
        scans_count=int(scans_count),
        findings_count=int(findings_count),
    )


def _serialize_scan(db: Session, s: Scan) -> ScanRead:
    project = db.get(Project, s.project_id)
    tasks = db.query(ScanTask).filter(ScanTask.scan_id == s.id).order_by(ScanTask.id).all()
    return ScanRead(
        id=s.id,
        project_id=s.project_id,
        project_name=project.name if project else None,
        target_id=s.target_id,
        target_display=s.target_display,
        categories=json.loads(s.scan_categories_json or "[]"),
        selected_tools=json.loads(s.selected_tools_json or "[]"),
        intensity=s.intensity,
        status=s.status,
        current_stage=s.current_stage,
        active_tool=s.active_tool,
        active_scan_approved=s.active_scan_approved,
        agent_plan=json.loads(s.agent_plan_json or "{}"),
        summary_text=s.summary_text,
        error_message=s.error_message,
        findings_count=s.findings_count,
        started_at=s.started_at,
        completed_at=s.completed_at,
        duration_seconds=s.duration_seconds,
        created_at=s.created_at,
        tasks=[ScanTaskRead.model_validate(t) for t in tasks],
    )


def _serialize_finding(db: Session, f: Finding) -> FindingRead:
    project = db.get(Project, f.project_id)
    return FindingRead(
        id=f.id,
        project_id=f.project_id,
        project_name=project.name if project else None,
        scan_id=f.scan_id,
        fingerprint=f.fingerprint,
        title=f.title,
        severity=f.severity,
        cvss_score=f.cvss_score,
        confidence=f.confidence,
        cwe_id=f.cwe_id,
        owasp_category=f.owasp_category,
        affected_location=f.affected_location,
        line_number=f.line_number,
        evidence=f.evidence,
        detection_tool=f.detection_tool,
        rule_id=f.rule_id,
        technical_explanation=f.technical_explanation,
        potential_impact=f.potential_impact,
        recommended_remediation=f.recommended_remediation,
        ai_analysis=json.loads(f.ai_analysis_json or "{}"),
        is_ai_hypothesis=f.is_ai_hypothesis,
        priority_score=f.priority_score,
        status=f.status,
        verification_status=f.verification_status,
        occurrence_count=f.occurrence_count,
        created_at=f.created_at,
        updated_at=f.updated_at,
    )


def _get_ollama_client(db: Session) -> OllamaClient:
    return OllamaClient(
        base_url=get_setting(db, "ollama_base_url", settings.ollama_base_url),
        model=get_setting(db, "ollama_default_model", settings.ollama_default_model),
    )


def _get_policy(db: Session) -> SecurityPolicyManager:
    allow_ext = get_setting(db, "allow_external_targets", "false") == "true"
    return SecurityPolicyManager(allow_external_targets=allow_ext)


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
    total_scans = db.query(func.count(Scan.id)).scalar() or 0
    total_projects = db.query(func.count(Project.id)).scalar() or 0
    open_findings = db.query(Finding).filter(Finding.status.notin_(["fixed", "false_positive"])).all()
    all_findings_count = db.query(func.count(Finding.id)).scalar() or 0

    sev_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0}
    for f in open_findings:
        if f.severity in sev_counts:
            sev_counts[f.severity] += 1

    penalty = (
        sev_counts["Critical"] * 25
        + sev_counts["High"] * 15
        + sev_counts["Medium"] * 7
        + sev_counts["Low"] * 2
    )
    posture_score = max(0, 100 - min(100, penalty)) if total_scans > 0 else None

    recent_scans = db.query(Scan).order_by(Scan.created_at.desc()).limit(6).all()
    latest_findings = db.query(Finding).order_by(Finding.created_at.desc()).limit(8).all()
    tools = db.query(ToolInventory).order_by(ToolInventory.name).all()
    if not tools:
        tm = ToolManager(_get_policy(db))
        tools = tm.sync_inventory(db)

    ollama_status = _get_ollama_client(db).check_status()

    return {
        "metrics": {
            "total_projects": int(total_projects),
            "total_scans": int(total_scans),
            "total_findings": int(all_findings_count),
            "open_findings": len(open_findings),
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
        "recent_scans": [_serialize_scan(db, s).model_dump(mode="json") for s in recent_scans],
        "latest_findings": [_serialize_finding(db, f).model_dump(mode="json") for f in latest_findings],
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


# --- Projects & Targets ---

@router.get("/projects", response_model=List[ProjectRead])
def list_projects(db: Session = Depends(get_db)) -> List[ProjectRead]:
    rows = db.query(Project).order_by(Project.updated_at.desc()).all()
    return [_serialize_project(db, p) for p in rows]


@router.post("/projects", response_model=ProjectRead, status_code=201)
def create_project(payload: ProjectCreate, db: Session = Depends(get_db)) -> ProjectRead:
    if db.query(Project).filter(Project.name == payload.name.strip()).first():
        raise HTTPException(status_code=409, detail="A project with this name already exists.")

    policy = _get_policy(db)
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
    return _serialize_project(db, project)


@router.get("/projects/{project_id}", response_model=ProjectRead)
def get_project(project_id: int, db: Session = Depends(get_db)) -> ProjectRead:
    project = db.get(Project, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found.")
    return _serialize_project(db, project)


@router.patch("/projects/{project_id}", response_model=ProjectRead)
def update_project(project_id: int, payload: ProjectUpdate, db: Session = Depends(get_db)) -> ProjectRead:
    project = db.get(Project, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found.")
    policy = _get_policy(db)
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
    return _serialize_project(db, project)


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

    policy = _get_policy(db)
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


# --- Scans ---

@router.post("/scans/plan")
def preview_scan_plan(payload: ScanCreate, db: Session = Depends(get_db)) -> Dict[str, Any]:
    project = db.get(Project, payload.project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found.")
    target = db.get(Target, payload.target_id) if payload.target_id else None
    policy = _get_policy(db)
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
    return [_serialize_scan(db, s) for s in rows]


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

    return _serialize_scan(db, scan)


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
        "new_findings": [_serialize_finding(db, f2[fp]).model_dump(mode="json") for fp in new_fps],
        "resolved_findings": [_serialize_finding(db, f1[fp]).model_dump(mode="json") for fp in resolved_fps],
        "persisting_findings": [_serialize_finding(db, f2[fp]).model_dump(mode="json") for fp in persisting_fps],
    }


@router.get("/scans/{scan_id}", response_model=ScanRead)
def get_scan(scan_id: int, db: Session = Depends(get_db)) -> ScanRead:
    scan = db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return _serialize_scan(db, scan)


@router.post("/scans/{scan_id}/cancel")
def cancel_scan(scan_id: int) -> Dict[str, Any]:
    cancelled = orchestrator.request_cancel(scan_id)
    return {"scan_id": scan_id, "cancel_requested": cancelled}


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

    return [_serialize_finding(db, f) for f in query.all()]


@router.get("/findings/{finding_id}", response_model=FindingRead)
def get_finding(finding_id: int, db: Session = Depends(get_db)) -> FindingRead:
    finding = db.get(Finding, finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found.")
    return _serialize_finding(db, finding)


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
    return _serialize_finding(db, finding)


@router.post("/findings/{finding_id}/analyze", response_model=FindingRead)
def analyze_finding_with_ai(finding_id: int, db: Session = Depends(get_db)) -> FindingRead:
    finding = db.get(Finding, finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found.")
    analyzer = FindingAnalyzer(_get_ollama_client(db))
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
    return _serialize_finding(db, finding)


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
    engine = VerificationEngine(ToolManager(_get_policy(db)), _get_policy(db))
    vr = engine.verify_finding(db, finding)
    return VerificationResultRead.model_validate(vr)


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
    engine = RemediationEngine(_get_ollama_client(db), _get_policy(db))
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
    engine = RemediationEngine(_get_ollama_client(db), _get_policy(db))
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
    engine = RemediationEngine(_get_ollama_client(db), _get_policy(db))
    try:
        updated = engine.rollback(db, proposal)
    except SecurityPolicyError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    return RemediationProposalRead.model_validate(updated)


# --- AI Security Analyst ---

@router.post("/analyst/chat", response_model=AnalystChatResponse)
def analyst_chat(payload: AnalystChatRequest, db: Session = Depends(get_db)) -> AnalystChatResponse:
    ollama = _get_ollama_client(db)
    status = ollama.check_status()

    # Gather real context strictly from SQLite
    context_lines: List[str] = []
    referenced: List[Dict[str, Any]] = []
    evidence_summary: List[str] = []

    if payload.project_id:
        project = db.get(Project, payload.project_id)
        if project:
            context_lines.append(f"Project: {project.name} | Source: {project.source_path or 'none'}")

    findings_query = db.query(Finding)
    if payload.finding_id:
        findings_query = findings_query.filter(Finding.id == payload.finding_id)
    elif payload.scan_id:
        findings_query = findings_query.filter(Finding.scan_id == payload.scan_id)
    elif payload.project_id:
        findings_query = findings_query.filter(Finding.project_id == payload.project_id)

    relevant = findings_query.order_by(Finding.priority_score.desc()).limit(12).all()
    if relevant:
        context_lines.append("Real findings recorded in database:")
        for f in relevant:
            loc = f"{f.affected_location}:{f.line_number}" if f.line_number else f.affected_location
            line = (
                f"- [ID #{f.id}] [{f.severity}] {f.title} | Tool: {f.detection_tool} | "
                f"CWE: {f.cwe_id or 'N/A'} | Location: {loc} | Status: {f.status} | Verification: {f.verification_status}"
            )
            context_lines.append(line)
            referenced.append(
                {
                    "id": f.id,
                    "title": f.title,
                    "severity": f.severity,
                    "detection_tool": f.detection_tool,
                    "affected_location": f.affected_location,
                }
            )
            if f.evidence:
                evidence_summary.append(f"[#{f.id}] {redact_text(f.evidence[:200])}")
    else:
        context_lines.append("No findings are currently recorded for the selected scope.")

    if not status["connected"] or not status["model_available"]:
        return AnalystChatResponse(
            answer=f"Local AI model is currently unavailable: {status.get('error')}",
            referenced_findings=referenced,
            evidence_summary=evidence_summary,
            model_used=ollama.model,
            ollama_connected=status["connected"],
            warnings=[str(status.get("error"))],
        )

    prompt = (
        "REAL DATABASE CONTEXT:\n"
        + "\n".join(context_lines)
        + "\n\nUSER QUESTION:\n"
        + payload.question
    )
    system_prompt = (
        "You are CyberAgent, a defensive local cybersecurity analyst. "
        "Answer strictly based on the real database context provided. "
        "Never claim to have executed scans, exploited targets, or verified fixes unless explicitly shown above. "
        "Do not invent CVSS scores, CWE IDs, or findings. Provide actionable defensive remediation advice."
    )
    try:
        answer = ollama.generate(prompt, system_prompt=system_prompt, temperature=0.2)
    except OllamaError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    return AnalystChatResponse(
        answer=redact_text(answer),
        referenced_findings=referenced,
        evidence_summary=evidence_summary,
        model_used=ollama.model,
        ollama_connected=True,
        is_ai_hypothesis=True,
    )


# --- Tools & Ollama ---

@router.get("/tools", response_model=List[ToolStatusRead])
def list_tools(refresh: bool = False, db: Session = Depends(get_db)) -> List[ToolStatusRead]:
    rows = db.query(ToolInventory).order_by(ToolInventory.name).all()
    if refresh or not rows:
        tm = ToolManager(_get_policy(db))
        rows = tm.sync_inventory(db)
    return [ToolStatusRead.model_validate(r) for r in rows]


@router.get("/ollama/status", response_model=OllamaStatusRead)
def ollama_status(db: Session = Depends(get_db)) -> OllamaStatusRead:
    return OllamaStatusRead(**_get_ollama_client(db).check_status())


@router.get("/models", response_model=List[OllamaModelInfo])
def list_installed_models(db: Session = Depends(get_db)) -> List[OllamaModelInfo]:
    """Discover locally installed Ollama models via GET /api/tags."""
    client = _get_ollama_client(db)
    try:
        return [OllamaModelInfo(**m) for m in client.list_models()]
    except OllamaError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.get("/models/status", response_model=OllamaStatusRead)
def models_status(db: Session = Depends(get_db)) -> OllamaStatusRead:
    """Return Ollama connection status, installed models, and active model availability."""
    return OllamaStatusRead(**_get_ollama_client(db).check_status())


@router.get("/models/selected", response_model=SelectedModelRead)
def get_selected_model(db: Session = Depends(get_db)) -> SelectedModelRead:
    """Return the currently selected model and its live availability."""
    status = _get_ollama_client(db).check_status()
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


# --- Reports ---

@router.get("/reports")
def list_reports() -> List[Dict[str, Any]]:
    settings.reports_dir.mkdir(parents=True, exist_ok=True)
    items = []
    for f in sorted(settings.reports_dir.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
        if f.is_file() and f.suffix.lower() in (".html", ".json", ".md"):
            items.append(
                {
                    "filename": f.name,
                    "format": f.suffix.lstrip(".").lower(),
                    "size_bytes": f.stat().st_size,
                    "modified_at": f.stat().st_mtime,
                }
            )
    return items


@router.post("/reports/generate")
def generate_report(payload: ReportCreateRequest, db: Session = Depends(get_db)) -> Dict[str, Any]:
    try:
        out_path = generate_report_file(db, payload.scan_id, payload.format)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    record_audit_event(
        db, "report_generated", target=out_path.name, status="success", details={"scan_id": payload.scan_id, "format": payload.format}
    )
    return {
        "filename": out_path.name,
        "format": payload.format,
        "size_bytes": out_path.stat().st_size,
        "download_url": f"/api/reports/download/{out_path.name}",
    }


@router.get("/reports/preview/{scan_id}")
def preview_report(scan_id: int, db: Session = Depends(get_db)) -> Dict[str, Any]:
    try:
        return build_report_payload(db, scan_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/reports/download/{filename}")
def download_report(filename: str):
    if "/" in filename or "\\" in filename or ".." in filename:
        raise HTTPException(status_code=400, detail="Invalid filename.")
    target = (settings.reports_dir / filename).resolve()
    try:
        target.relative_to(settings.reports_dir.resolve())
    except ValueError as exc:
        raise HTTPException(status_code=403, detail="Access denied.") from exc
    if not target.is_file():
        raise HTTPException(status_code=404, detail="Report file not found.")
    media = {
        ".html": "text/html",
        ".json": "application/json",
        ".md": "text/markdown",
    }.get(target.suffix.lower(), "application/octet-stream")
    return FileResponse(path=str(target), filename=target.name, media_type=media)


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
