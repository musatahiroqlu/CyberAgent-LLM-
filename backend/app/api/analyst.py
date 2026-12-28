"""Grounded AI security analyst chat."""
from __future__ import annotations

from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.agent.ollama_client import OllamaError
from app.api.deps import get_ollama_client
from app.database.session import get_db
from app.models.entities import (
    ExternalScanRun,
    ExternalTarget,
    Finding,
    Project,
)
from app.schemas.api import (
    AnalystChatRequest,
    AnalystChatResponse,
)
from app.security.redactor import redact_text
from app.services import external_findings as ext

router = APIRouter()

_LOCAL_LIMIT = 12
_EXTERNAL_LIMIT = 12
# With no scope selected the context mixes both sources, so each gets a smaller share.
_GLOBAL_LOCAL_LIMIT = 10
_GLOBAL_EXTERNAL_LIMIT = 8


class _Context:
    def __init__(self) -> None:
        self.lines: List[str] = []
        self.referenced: List[Dict[str, Any]] = []
        self.evidence: List[str] = []


def _add_local(db: Session, payload: AnalystChatRequest, ctx: _Context, limit: int) -> int:
    if payload.project_id:
        project = db.get(Project, payload.project_id)
        if project:
            ctx.lines.append(f"Project: {project.name} | Source: {project.source_path or 'none'}")

    q = db.query(Finding)
    if payload.finding_id:
        q = q.filter(Finding.id == payload.finding_id)
    elif payload.scan_id:
        q = q.filter(Finding.scan_id == payload.scan_id)
    elif payload.project_id:
        q = q.filter(Finding.project_id == payload.project_id)
    rows = q.order_by(Finding.priority_score.desc()).limit(limit).all()
    if rows:
        ctx.lines.append("Real findings from local project scans:")
    for f in rows:
        loc = f"{f.affected_location}:{f.line_number}" if f.line_number else f.affected_location
        ctx.lines.append(
            f"- [ID #{f.id}] [{f.severity}] {f.title} | Tool: {f.detection_tool} | "
            f"CWE: {f.cwe_id or 'N/A'} | Location: {loc} | Status: {f.status} | Verification: {f.verification_status}"
        )
        ctx.referenced.append(
            {
                "id": f.id,
                "source": "local",
                "title": f.title,
                "severity": f.severity,
                "detection_tool": f.detection_tool,
                "affected_location": f.affected_location,
            }
        )
        if f.evidence:
            ctx.evidence.append(f"[#{f.id}] {redact_text(f.evidence[:200])}")
    return len(rows)


def _add_external(db: Session, payload: AnalystChatRequest, ctx: _Context, limit: int) -> int:
    target_id = payload.external_target_id
    if payload.external_scan_id and not target_id:
        run = db.get(ExternalScanRun, payload.external_scan_id)
        target_id = run.target_id if run else None
    if target_id:
        target = db.get(ExternalTarget, target_id)
        if target:
            ctx.lines.append(f"External target: {target.name} | Address: {target.normalized_target} | Type: {target.target_type}")
    if payload.external_scan_id:
        run = db.get(ExternalScanRun, payload.external_scan_id)
        if run:
            ctx.lines.append(f"External scan run #{run.id} | Profile: {run.profile} | Status: {run.status}")
            if run.summary_text:
                ctx.lines.append(f"Run summary: {redact_text(run.summary_text[:600])}")

    q = ext.scoped_query(
        db,
        target_id=target_id,
        scan_id=payload.external_scan_id,
        finding_id=payload.external_finding_id,
    )
    rows = ext.order_by_priority(q).limit(limit).all()
    if rows:
        ctx.lines.append("Real findings from authorized external scans (latest run per target unless a run is selected):")
    for f in rows:
        ctx.lines.append(
            f"- [External ID X#{f.id}] [{f.severity}] {f.title} | Tool: {f.source_tool} | "
            f"CWE: {f.cwe_id or 'N/A'} | Asset: {f.affected_asset} | Status: {f.status} | Run: #{f.scan_id}"
        )
        ctx.referenced.append(
            {
                "id": f.id,
                "source": "external",
                "target_id": f.target_id,
                "scan_id": f.scan_id,
                "title": f.title,
                "severity": f.severity,
                "detection_tool": f.source_tool,
                "affected_location": f.affected_asset,
            }
        )
        if f.evidence:
            ctx.evidence.append(f"[X#{f.id}] {redact_text(f.evidence[:200])}")
    return len(rows)


# --- AI Security Analyst ---

@router.post("/analyst/chat", response_model=AnalystChatResponse)
def analyst_chat(payload: AnalystChatRequest, db: Session = Depends(get_db)) -> AnalystChatResponse:
    ollama = get_ollama_client(db)
    status = ollama.check_status()

    # Gather real context strictly from SQLite
    ctx = _Context()
    external_scope = any((payload.external_target_id, payload.external_scan_id, payload.external_finding_id))
    local_scope = any((payload.project_id, payload.scan_id, payload.finding_id))
    if external_scope:
        found = _add_external(db, payload, ctx, _EXTERNAL_LIMIT)
    elif local_scope:
        found = _add_local(db, payload, ctx, _LOCAL_LIMIT)
    else:
        found = _add_local(db, payload, ctx, _GLOBAL_LOCAL_LIMIT) + _add_external(db, payload, ctx, _GLOBAL_EXTERNAL_LIMIT)
    if not found:
        ctx.lines.append("No findings are currently recorded for the selected scope.")

    if not status["connected"] or not status["model_available"]:
        return AnalystChatResponse(
            answer=f"Local AI model is currently unavailable: {status.get('error')}",
            referenced_findings=ctx.referenced,
            evidence_summary=ctx.evidence,
            model_used=ollama.model,
            ollama_connected=status["connected"],
            warnings=[str(status.get("error"))],
        )

    prompt = (
        "REAL DATABASE CONTEXT:\n"
        + "\n".join(ctx.lines)
        + "\n\nUSER QUESTION:\n"
        + payload.question
    )
    system_prompt = (
        "You are CyberAgent, a defensive local cybersecurity analyst. "
        "Answer strictly based on the real database context provided. "
        "Never claim to have executed scans, exploited targets, or verified fixes unless explicitly shown above. "
        "Do not invent CVSS scores, CWE IDs, or findings. Provide actionable defensive remediation advice. "
        "Refer to local findings as #ID and external findings as X#ID."
    )
    try:
        answer = ollama.generate(prompt, system_prompt=system_prompt, temperature=0.2)
    except OllamaError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    return AnalystChatResponse(
        answer=redact_text(answer),
        referenced_findings=ctx.referenced,
        evidence_summary=ctx.evidence,
        model_used=ollama.model,
        ollama_connected=True,
        is_ai_hypothesis=True,
    )
