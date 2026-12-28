"""Shared FastAPI dependencies built from persisted settings."""
from __future__ import annotations

from sqlalchemy.orm import Session

from app.agent.ollama_client import OllamaClient
from app.core.config import settings
from app.security.policy import SecurityPolicyManager
from app.services.settings_service import get_setting


def get_ollama_client(db: Session) -> OllamaClient:
    return OllamaClient(
        base_url=get_setting(db, "ollama_base_url", settings.ollama_base_url),
        model=get_setting(db, "ollama_default_model", settings.ollama_default_model),
    )


def get_policy(db: Session) -> SecurityPolicyManager:
    allow_ext = get_setting(db, "allow_external_targets", "false") == "true"
    return SecurityPolicyManager(allow_external_targets=allow_ext)

