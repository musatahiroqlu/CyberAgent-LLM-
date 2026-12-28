"""Application configuration and workspace path management."""
from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Optional

from pydantic import Field, model_validator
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

    # Paths. Sub-paths left unset are derived from workspace_dir, so a single
    # CYBERAGENT_WORKSPACE_DIR override moves everything (used by the test suite).
    base_dir: Path = BASE_DIR
    workspace_dir: Path = WORKSPACE_DIR
    projects_dir: Optional[Path] = None
    scans_dir: Optional[Path] = None
    reports_dir: Optional[Path] = None
    backups_dir: Optional[Path] = None
    logs_dir: Optional[Path] = None
    temp_dir: Optional[Path] = None
    local_tools_dir: Path = LOCAL_TOOLS_DIR
    database_path: Optional[Path] = None

    # Ollama
    ollama_base_url: str = "http://127.0.0.1:11434"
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

    # Tool discovery: results are cached this many seconds (detection spawns subprocesses).
    tool_detection_ttl_seconds: int = 120
    # Skip the tool inventory sync at startup (tests, CI).
    skip_startup_tool_sync: bool = False

    # External scanning
    # External scans run AI triage on at most this many top-priority findings per run.
    external_ai_triage_limit: int = Field(default=5, ge=0, le=50)
    external_tool_timeouts: Dict[str, int] = Field(
        default_factory=lambda: {"nmap": 420, "owasp_zap": 900, "http_inspector": 45}
    )
    # OWASP ZAP daemon API (key only needed when the daemon enforces one).
    zap_api_url: str = "http://127.0.0.1:8080"
    zap_api_key: str = ""

    @model_validator(mode="after")
    def _derive_paths(self) -> "Settings":
        ws = self.workspace_dir
        self.projects_dir = self.projects_dir or ws / "projects"
        self.scans_dir = self.scans_dir or ws / "scans"
        self.reports_dir = self.reports_dir or ws / "reports"
        self.backups_dir = self.backups_dir or ws / "backups"
        self.logs_dir = self.logs_dir or ws / "logs"
        self.temp_dir = self.temp_dir or ws / "temporary"
        self.database_path = self.database_path or ws / "cyberagent.db"
        return self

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
