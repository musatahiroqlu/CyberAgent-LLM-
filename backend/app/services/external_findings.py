"""Shared logic for external findings: scoping, serialization, priority and AI triage.

External scans store results in ``external_findings`` (one row per finding per run). The
findings list, the dashboard and the analyst read them through these helpers so every
consumer agrees on what "current" means: for each target, the latest finished run of each
scan profile (a web_baseline run is not replaced by a later port-only run), with a finding
reported by several of those runs shown once, from the newest.
"""
from __future__ import annotations

import json
import logging
from typing import Any, Dict, Iterable, List, Optional, Sequence

from sqlalchemy import Select, func, select
from sqlalchemy.orm import Query, Session

from app.agent.finding_analyzer import FindingAnalyzer, VulnerabilityPrioritizer
from app.models.entities import ExternalFinding, ExternalScanRun, ExternalTarget

logger = logging.getLogger(__name__)

# Runs still in flight are skipped so the list never shows a half-written run.
FINISHED_RUN_STATUSES = ("completed", "partial", "failed", "cancelled")
# Triage decisions worth keeping when the same finding shows up again in a later run.
STICKY_STATUSES = ("confirmed", "false_positive", "accepted_risk", "in_remediation", "fixed")


def latest_run_ids(db: Session, target_id: Optional[int] = None) -> List[int]:
    """Id of the latest finished run per (target, profile), for every target or one."""
    q = db.query(func.max(ExternalScanRun.id)).filter(ExternalScanRun.status.in_(FINISHED_RUN_STATUSES))
    if target_id is not None:
        q = q.filter(ExternalScanRun.target_id == target_id)
    return [rid for (rid,) in q.group_by(ExternalScanRun.target_id, ExternalScanRun.profile).all() if rid is not None]


def current_finding_ids(db: Session, target_id: Optional[int] = None) -> Select:
    """Ids of the current external findings: newest row per (target, fingerprint) in the latest runs."""
    return (
        select(func.max(ExternalFinding.id))
        .where(ExternalFinding.scan_id.in_(latest_run_ids(db, target_id)))
        .group_by(ExternalFinding.target_id, ExternalFinding.fingerprint)
    )


def scoped_query(
    db: Session,
    *,
    target_id: Optional[int] = None,
    scan_id: Optional[int] = None,
    finding_id: Optional[int] = None,
    latest_only: bool = True,
) -> Query:
    """External findings for the narrowest scope given; defaults to every target's latest run."""
    q = db.query(ExternalFinding)
    if finding_id is not None:
        return q.filter(ExternalFinding.id == finding_id)
    if scan_id is not None:
        return q.filter(ExternalFinding.scan_id == scan_id)
    if target_id is not None:
        q = q.filter(ExternalFinding.target_id == target_id)
    if latest_only:
        q = q.filter(ExternalFinding.id.in_(current_finding_ids(db, target_id)))
    return q


def order_by_priority(q: Query) -> Query:
    return q.order_by(
        func.coalesce(ExternalFinding.priority_score, -1.0).desc(),
        ExternalFinding.id.desc(),
    )


def compute_priority(severity: str, confidence: str, cwe_id: Optional[str], occurrence_count: int = 1) -> float:
    return VulnerabilityPrioritizer.compute_priority_score(
        severity=severity, confidence=confidence, cwe_id=cwe_id, occurrence_count=occurrence_count
    )


def sticky_statuses(db: Session, target_id: int, fingerprints: Iterable[str]) -> Dict[str, str]:
    """Most recent non-default triage status per fingerprint for a target."""
    fps = set(fingerprints)
    if not fps:
        return {}
    rows = (
        db.query(ExternalFinding.fingerprint, ExternalFinding.status)
        .filter(
            ExternalFinding.target_id == target_id,
            ExternalFinding.fingerprint.in_(fps),
            ExternalFinding.status.in_(STICKY_STATUSES),
        )
        .order_by(ExternalFinding.id.asc())
        .all()
    )
    return {fp: status for fp, status in rows}  # later rows win


def prior_run_counts(db: Session, target_id: int, fingerprints: Iterable[str], *, before_run_id: int) -> Dict[str, int]:
    """How many earlier runs of a target already reported each fingerprint."""
    fps = set(fingerprints)
    if not fps:
        return {}
    rows = (
        db.query(ExternalFinding.fingerprint, func.count(func.distinct(ExternalFinding.scan_id)))
        .filter(
            ExternalFinding.target_id == target_id,
            ExternalFinding.fingerprint.in_(fps),
            ExternalFinding.scan_id < before_run_id,
        )
        .group_by(ExternalFinding.fingerprint)
        .all()
    )
    return {fp: int(n) for fp, n in rows}


def _occurrences(db: Session, rows: Sequence[ExternalFinding]) -> Dict[tuple, int]:
    if not rows:
        return {}
    pairs = {(r.target_id, r.fingerprint) for r in rows}
    counts = (
        db.query(ExternalFinding.target_id, ExternalFinding.fingerprint, func.count(func.distinct(ExternalFinding.scan_id)))
        .filter(
            ExternalFinding.target_id.in_({t for t, _ in pairs}),
            ExternalFinding.fingerprint.in_({fp for _, fp in pairs}),
        )
        .group_by(ExternalFinding.target_id, ExternalFinding.fingerprint)
        .all()
    )
    return {(t, fp): int(n) for t, fp, n in counts}


def _load_json(raw: Optional[str]) -> Dict[str, Any]:
    try:
        value = json.loads(raw or "{}")
    except (TypeError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def serialize(db: Session, rows: Sequence[ExternalFinding]) -> List[Dict[str, Any]]:
    """Finding-shaped dicts (field names match FindingRead) with source='external'."""
    target_ids = {r.target_id for r in rows}
    targets = (
        {t.id: t for t in db.query(ExternalTarget).filter(ExternalTarget.id.in_(target_ids)).all()} if target_ids else {}
    )
    occ = _occurrences(db, rows)
    out: List[Dict[str, Any]] = []
    for r in rows:
        t = targets.get(r.target_id)
        ai = _load_json(r.ai_analysis_json)
        out.append(
            {
                "id": r.id,
                "source": "external",
                "target_id": r.target_id,
                "target_name": t.name if t else None,
                "target_value": t.normalized_target if t else None,
                "scan_id": r.scan_id,
                "fingerprint": r.fingerprint,
                "title": r.title,
                "severity": r.severity,
                "confidence": r.confidence,
                "cwe_id": r.cwe_id,
                "owasp_category": r.owasp_category,
                "affected_location": r.affected_asset,
                "evidence": r.evidence,
                "detection_tool": r.source_tool,
                "technical_explanation": r.description,
                "recommended_remediation": r.recommendation,
                "ai_analysis": ai,
                "is_ai_hypothesis": bool(ai.get("is_ai_hypothesis")),
                # Rows from before priorities were stored get the same deterministic score.
                "priority_score": r.priority_score
                if r.priority_score is not None
                else compute_priority(r.severity, r.confidence, r.cwe_id),
                "status": r.status,
                "occurrence_count": occ.get((r.target_id, r.fingerprint), 1),
                "created_at": r.detected_at,
                "updated_at": r.updated_at or r.detected_at,
            }
        )
    return out


def analyzer_input(row: ExternalFinding) -> Dict[str, Any]:
    return {
        "title": row.title,
        "detection_tool": row.source_tool,
        "severity": row.severity,
        "cwe_id": row.cwe_id,
        "affected_location": row.affected_asset,
        "evidence": row.evidence,
        "technical_explanation": row.description,
    }


def triage(analyzer: FindingAnalyzer, row: ExternalFinding) -> Dict[str, Any]:
    """Run AI triage on one external finding and store the result on the row (caller commits)."""
    result = analyzer.analyze_finding(analyzer_input(row))
    row.ai_analysis_json = json.dumps(result, ensure_ascii=False)
    return result
