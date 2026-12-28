"""Startup recovery for work that was interrupted by a backend restart.

Scan workers are in-process threads. If the backend stops mid-scan, rows stay
'pending'/'running' forever and the UI shows a scan that will never finish.
On startup no worker can be alive yet, so every such row is closed out.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Dict

from sqlalchemy.orm import Session

from app.models.entities import ExternalScanRun, PassiveReconRun, Scan, ScanTask

_ACTIVE = ("pending", "running", "queued")
_REASON = "Interrupted: the backend restarted while this was running."


def recover_interrupted_work(db: Session) -> Dict[str, int]:
    now = datetime.now(timezone.utc)
    counts = {"scans": 0, "scan_tasks": 0, "external_scans": 0, "recon_runs": 0}

    for scan in db.query(Scan).filter(Scan.status.in_(_ACTIVE)).all():
        scan.status = "failed"
        scan.current_stage = "interrupted"
        scan.active_tool = None
        scan.error_message = scan.error_message or _REASON
        scan.completed_at = scan.completed_at or now
        counts["scans"] += 1

    for task in db.query(ScanTask).filter(ScanTask.status.in_(_ACTIVE)).all():
        task.status = "skipped" if task.status != "running" else "failed"
        task.error_message = task.error_message or _REASON
        counts["scan_tasks"] += 1

    for run in db.query(ExternalScanRun).filter(ExternalScanRun.status.in_(_ACTIVE)).all():
        run.status = "failed"
        run.current_stage = "interrupted"
        run.active_tool = None
        run.error_message = run.error_message or _REASON
        run.completed_at = run.completed_at or now
        counts["external_scans"] += 1

    for recon in db.query(PassiveReconRun).filter(PassiveReconRun.status.in_(_ACTIVE)).all():
        recon.status = "failed"
        recon.error_message = recon.error_message or _REASON
        recon.completed_at = recon.completed_at or now
        counts["recon_runs"] += 1

    if any(counts.values()):
        db.commit()
    return counts
