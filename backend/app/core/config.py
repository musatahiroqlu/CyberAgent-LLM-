"""Application configuration and workspace path management."""
from __future__ import annotations

from pathlib import Path
from typing import List
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


# CyberAgent/backend/app/core/config.py -> CyberAgent/
BASE_DIR = Path(__file__).resolve().parents[3]
WORKSPACE_DIR = BASE_DIR / "agent_workspace"
LOCAL_TOOLS_DIR = BASE_DIR / "local_tools"
CONFIG_DIR = BASE_DIR / "config"


class Settings(BaseSettings):
    """Runtime settings with safe local-only defaults."""

    model_config = SettingsConfigDict(
        env_prefix="CYBERAGENT_",
        env_file=str(BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "CyberAgent Local Security Assessment Platform"
    app_version: str = "1.0.0"

    # Server
    host: str = "127.0.0.1"
    port: int = 8000
    cors_origins: List[str] = Field(
        default_factory=lambda: [
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "http://localhost:4173",
            "http://127.0.0.1:4173",
        ]
    )

    # Paths
    base_dir: Path = BASE_DIR
    workspace_dir: Path = WORKSPACE_DIR
    projects_dir: Path = WORKSPACE_DIR / "projects"
    scans_dir: Path = WORKSPACE_DIR / "scans"
    reports_dir: Path = WORKSPACE_DIR / "reports"
    backups_dir: Path = WORKSPACE_DIR / "backups"
    logs_dir: Path = WORKSPACE_DIR / "logs"
    temp_dir: Path = WORKSPACE_DIR / "temporary"
    local_tools_dir: Path = LOCAL_TOOLS_DIR
    database_path: Path = WORKSPACE_DIR / "cyberagent.db"

    # Ollama
    ollama_base_url: str = "http://localhost:11434"
    ollama_default_model: str = ""
    ollama_timeout_seconds: int = 120
    ollama_max_retries: int = 2
    ollama_max_context_chars: int = 12000

    # Security policy
    allow_external_targets: bool = False
    require_approval_for_active_scans: bool = True
    require_approval_for_remediation: bool = True
    max_concurrent_scans: int = 1
    default_tool_timeout_seconds: int = 180
    max_file_size_bytes: int = 2 * 1024 * 1024  # 2 MiB
    redact_secrets: bool = True

    def ensure_directories(self) -> None:
        """Create required runtime directories safely."""
        for directory in (
            self.workspace_dir,
            self.projects_dir,
            self.scans_dir,
            self.reports_dir,
            self.backups_dir,
            self.logs_dir,
            self.temp_dir,
            self.local_tools_dir,
        ):
            directory.mkdir(parents=True, exist_ok=True)


settings = Settings()
settings.ensure_directories()
