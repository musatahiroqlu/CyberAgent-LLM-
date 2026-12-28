"""Report generation, preview and download."""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.core.config import settings
from app.database.session import get_db
from app.reports.generator import (
    build_external_report_payload,
    build_report_payload,
    generate_external_report_file,
    generate_report_file,
)
from app.schemas.api import (
    ReportCreateRequest,
)
from app.services.audit import record_audit_event

router = APIRouter()

# --- Reports ---

_NAME = re.compile(r"^cyberagent_(scan|external)_(\d+)_")


def _source_of(filename: str) -> Tuple[str, Optional[int]]:
    """('local' | 'external', id) parsed from a generated report's filename."""
    m = _NAME.match(filename)
    if not m:
        return "local", None
    return ("external" if m.group(1) == "external" else "local"), int(m.group(2))


@router.get("/reports")
def list_reports() -> List[Dict[str, Any]]:
    settings.reports_dir.mkdir(parents=True, exist_ok=True)
    items = []
    for f in sorted(settings.reports_dir.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
        if f.is_file() and f.suffix.lower() in (".html", ".json", ".md"):
            kind, source_id = _source_of(f.name)
            items.append(
                {
                    "filename": f.name,
                    "kind": kind,
                    "source_id": source_id,
                    "format": f.suffix.lstrip(".").lower(),
                    "size_bytes": f.stat().st_size,
                    "modified_at": f.stat().st_mtime,
                }
            )
    return items


@router.post("/reports/generate")
def generate_report(payload: ReportCreateRequest, db: Session = Depends(get_db)) -> Dict[str, Any]:
    try:
        if payload.external_scan_id is not None:
            out_path = generate_external_report_file(db, payload.external_scan_id, payload.format)
        else:
            out_path = generate_report_file(db, payload.scan_id, payload.format)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    kind, source_id = _source_of(out_path.name)
    record_audit_event(
        db,
        "report_generated",
        target=out_path.name,
        status="success",
        details={
            "scan_id": payload.scan_id,
            "external_scan_id": payload.external_scan_id,
            "format": payload.format,
        },
    )
    return {
        "filename": out_path.name,
        "kind": kind,
        "source_id": source_id,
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


@router.get("/reports/preview/external/{run_id}")
def preview_external_report(run_id: int, db: Session = Depends(get_db)) -> Dict[str, Any]:
    try:
        return build_external_report_payload(db, run_id)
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
