"""Audit logging service persisting security-relevant actions in SQLite."""
from __future__ import annotations

import json
from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

from app.core.logging_utils import logger
from app.models.entities import AuditLog
from app.security.redactor import redact_obj, redact_text


def record_audit_event(
    db: Session,
    event_type: str,
    target: str = "",
    status: str = "info",
    actor: str = "user",
    details: Optional[Dict[str, Any]] = None,
) -> AuditLog:
    """Write a redacted audit log entry to SQLite."""
    safe_details = redact_obj(details or {})
    entry = AuditLog(
        event_type=event_type,
        actor=actor,
        target=redact_text(target)[:300],
        status=status,
        details_json=json.dumps(safe_details, ensure_ascii=False),
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    logger.info("AUDIT | %s | status=%s | target=%s", event_type, status, entry.target)
    return entry
