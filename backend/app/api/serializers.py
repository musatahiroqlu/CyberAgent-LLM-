"""Response serializers shared by the API modules.

The plural helpers load related rows in one query per relation, so list endpoints
cost a constant number of queries instead of one or two per row (N+1).
"""
from __future__ import annotations

import json
from collections import defaultdict
from typing import Dict, Iterable, List, Optional, Sequence

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models.entities import Finding, Project, Scan, ScanTask
from app.schemas.api import FindingRead, ProjectRead, ScanRead, ScanTaskRead, TargetRead


def _json(raw: Optional[str], default):
    if not raw:
        return default
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return default


def _project_names(db: Session, ids: Iterable[int]) -> Dict[int, str]:
    wanted = {i for i in ids if i is not None}
    if not wanted:
        return {}
    return dict(db.query(Project.id, Project.name).filter(Project.id.in_(wanted)).all())


# --- Projects -----------------------------------------------------------------

def serialize_projects(db: Session, projects: Sequence[Project]) -> List[ProjectRead]:
    ids = [p.id for p in projects]
    scan_counts: Dict[int, int] = {}
    finding_counts: Dict[int, int] = {}
    if ids:
        scan_counts = dict(db.query(Scan.project_id, func.count(Scan.id)).filter(Scan.project_id.in_(ids)).group_by(Scan.project_id).all())
        finding_counts = dict(
            db.query(Finding.project_id, func.count(Finding.id)).filter(Finding.project_id.in_(ids)).group_by(Finding.project_id).all()
        )
    return [
        ProjectRead(
            id=p.id,
            name=p.name,
            description=p.description,
            source_path=p.source_path,
            tech_stack=_json(p.tech_stack_json, {}),
            created_at=p.created_at,
            updated_at=p.updated_at,
            targets=[TargetRead.model_validate(t) for t in p.targets],
            scans_count=int(scan_counts.get(p.id, 0)),
            findings_count=int(finding_counts.get(p.id, 0)),
        )
        for p in projects
    ]


def serialize_project(db: Session, p: Project) -> ProjectRead:
    return serialize_projects(db, [p])[0]


# --- Scans --------------------------------------------------------------------

def serialize_scans(db: Session, scans: Sequence[Scan]) -> List[ScanRead]:
    ids = [s.id for s in scans]
    tasks_by_scan: Dict[int, List[ScanTask]] = defaultdict(list)
    if ids:
        for t in db.query(ScanTask).filter(ScanTask.scan_id.in_(ids)).order_by(ScanTask.id).all():
            tasks_by_scan[t.scan_id].append(t)
    names = _project_names(db, (s.project_id for s in scans))
    return [
        ScanRead(
            id=s.id,
            project_id=s.project_id,
            project_name=names.get(s.project_id),
            target_id=s.target_id,
            target_display=s.target_display,
            categories=_json(s.scan_categories_json, []),
            selected_tools=_json(s.selected_tools_json, []),
            intensity=s.intensity,
            status=s.status,
            current_stage=s.current_stage,
            active_tool=s.active_tool,
            active_scan_approved=s.active_scan_approved,
            agent_plan=_json(s.agent_plan_json, {}),
            summary_text=s.summary_text,
            error_message=s.error_message,
            findings_count=s.findings_count,
            started_at=s.started_at,
            completed_at=s.completed_at,
            duration_seconds=s.duration_seconds,
            created_at=s.created_at,
            tasks=[ScanTaskRead.model_validate(t) for t in tasks_by_scan.get(s.id, [])],
        )
        for s in scans
    ]


def serialize_scan(db: Session, s: Scan) -> ScanRead:
    return serialize_scans(db, [s])[0]


# --- Findings -----------------------------------------------------------------

def serialize_findings(db: Session, findings: Sequence[Finding]) -> List[FindingRead]:
    names = _project_names(db, (f.project_id for f in findings))
    return [
        FindingRead(
            id=f.id,
            project_id=f.project_id,
            project_name=names.get(f.project_id),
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
            ai_analysis=_json(f.ai_analysis_json, {}),
            is_ai_hypothesis=f.is_ai_hypothesis,
            priority_score=f.priority_score,
            status=f.status,
            verification_status=f.verification_status,
            occurrence_count=f.occurrence_count,
            created_at=f.created_at,
            updated_at=f.updated_at,
        )
        for f in findings
    ]


def serialize_finding(db: Session, f: Finding) -> FindingRead:
    return serialize_findings(db, [f])[0]
