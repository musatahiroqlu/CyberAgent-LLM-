"""Persistent application settings backed by SQLite."""
from __future__ import annotations

from typing import Any, Dict

from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.entities import AppSetting


DEFAULT_DB_SETTINGS: Dict[str, str] = {
    "ollama_base_url": settings.ollama_base_url,
    "ollama_default_model": settings.ollama_default_model,
    "allow_external_targets": str(settings.allow_external_targets).lower(),
    "require_approval_for_active_scans": str(settings.require_approval_for_active_scans).lower(),
    "require_approval_for_remediation": str(settings.require_approval_for_remediation).lower(),
    "default_tool_timeout_seconds": str(settings.default_tool_timeout_seconds),
    "theme": "dark",
}


def get_setting(db: Session, key: str, default: str = "") -> str:
    row = db.get(AppSetting, key)
    if row is not None:
        return row.value
    return DEFAULT_DB_SETTINGS.get(key, default)


def set_setting(db: Session, key: str, value: Any) -> AppSetting:
    str_val = str(value).lower() if isinstance(value, bool) else str(value)
    row = db.get(AppSetting, key)
    if row is None:
        row = AppSetting(key=key, value=str_val)
        db.add(row)
    else:
        row.value = str_val
    db.commit()
    db.refresh(row)
    return row


def get_all_settings(db: Session) -> Dict[str, Any]:
    merged = dict(DEFAULT_DB_SETTINGS)
    for row in db.query(AppSetting).all():
        merged[row.key] = row.value

    return {
        "ollama_base_url": merged["ollama_base_url"],
        "ollama_default_model": merged["ollama_default_model"],
        "allow_external_targets": merged["allow_external_targets"] == "true",
        "require_approval_for_active_scans": merged["require_approval_for_active_scans"] == "true",
        "require_approval_for_remediation": merged["require_approval_for_remediation"] == "true",
        "default_tool_timeout_seconds": int(merged.get("default_tool_timeout_seconds", "180")),
        "theme": merged.get("theme", "dark"),
        "workspace_dir": str(settings.workspace_dir),
        "projects_dir": str(settings.projects_dir),
        "app_name": settings.app_name,
        "app_version": settings.app_version,
    }
