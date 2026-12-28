"""Base classes and normalized data models for all security tool wrappers."""
from __future__ import annotations

import hashlib
import shutil
import subprocess
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from app.core.cancellation import OperationCancelled, is_cancelled
from app.core.config import settings
from app.security.policy import SecurityPolicyError, SecurityPolicyManager
from app.security.redactor import redact_text


@dataclass
class NormalizedFinding:
    """Standardized vulnerability finding returned by every tool wrapper."""

    title: str
    severity: str  # Critical | High | Medium | Low | Informational
    confidence: str = "Medium"  # High | Medium | Low
    detection_tool: str = ""
    affected_location: str = ""
    evidence: str = ""
    technical_explanation: str = ""
    potential_impact: str = ""
    recommended_remediation: str = ""
    cvss_score: Optional[float] = None
    cwe_id: Optional[str] = None
    owasp_category: Optional[str] = None
    line_number: Optional[int] = None
    rule_id: Optional[str] = None
    is_ai_hypothesis: bool = False
    raw_metadata: Dict[str, Any] = field(default_factory=dict)

    def compute_fingerprint(self) -> str:
        """Deterministic fingerprint used for finding deduplication."""
        parts = [
            self.detection_tool.lower().strip(),
            (self.rule_id or self.title).lower().strip(),
            self.affected_location.replace("\\", "/").lower().strip(),
            str(self.line_number or 0),
        ]
        digest = hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()
        return digest[:32]


@dataclass
class ToolInfo:
    """Discovery and metadata snapshot for a security tool."""

    name: str
    display_name: str
    category: str
    installed: bool
    version: Optional[str] = None
    executable_path: Optional[str] = None
    status: str = "missing"  # available | missing | error | requires_elevation
    install_method: str = ""
    notes: str = ""


@dataclass
class ToolExecutionResult:
    """Structured result from executing a tool wrapper."""

    tool_name: str
    success: bool
    command_summary: str
    findings: List[NormalizedFinding] = field(default_factory=list)
    log_output: str = ""
    error_message: Optional[str] = None
    duration_seconds: float = 0.0
    metadata: Dict[str, Any] = field(default_factory=dict)


def normalize_severity(raw: Optional[str]) -> str:
    """Map tool-specific severity labels into CyberAgent standard levels."""
    if not raw:
        return "Informational"
    val = str(raw).strip().lower()
    if val in ("critical", "crit", "4"):
        return "Critical"
    if val in ("high", "error", "severe", "3"):
        return "High"
    if val in ("medium", "moderate", "warning", "warn", "2"):
        return "Medium"
    if val in ("low", "1"):
        return "Low"
    return "Informational"


def find_executable(candidates: List[str], extra_paths: Optional[List[Path]] = None) -> Optional[Path]:
    """Locate an executable in local_tools/, PATH, or known official install directories."""
    local_dir = settings.local_tools_dir
    for name in candidates:
        if local_dir.exists():
            direct = local_dir / name
            if direct.is_file():
                return direct.resolve()
            # Search one or two levels deep in local_tools/
            for match in local_dir.rglob(name):
                if match.is_file():
                    return match.resolve()

    for name in candidates:
        found = shutil.which(name)
        if found:
            return Path(found).resolve()

    for path in extra_paths or []:
        if path.is_file():
            return path.resolve()

    return None


def run_safe_subprocess(
    args: List[str],
    *,
    timeout_seconds: int = 180,
    cwd: Optional[Path] = None,
) -> subprocess.CompletedProcess[str]:
    """Run a predefined tool command safely without shell=True and with timeout.

    The process is polled so a user stop request (see app.core.cancellation) kills it
    within ~0.5s instead of waiting for the tool to finish. Raises
    subprocess.TimeoutExpired on timeout and OperationCancelled on stop, as before.
    """
    if not args:
        raise SecurityPolicyError("Subprocess command cannot be empty.")
    proc = subprocess.Popen(
        args,
        cwd=str(cwd) if cwd else None,
        shell=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        stdin=subprocess.DEVNULL,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    deadline = time.monotonic() + timeout_seconds
    while True:
        try:
            stdout, stderr = proc.communicate(timeout=_POLL_SECONDS)
            return subprocess.CompletedProcess(args, proc.returncode, stdout, stderr)
        except subprocess.TimeoutExpired:
            if is_cancelled():
                _kill(proc)
                raise OperationCancelled(f"{Path(args[0]).name} stopped by user request.")
            if time.monotonic() >= deadline:
                _kill(proc)
                raise subprocess.TimeoutExpired(args, timeout_seconds)


_POLL_SECONDS = 0.5


def _kill(proc: subprocess.Popen[str]) -> None:
    try:
        proc.kill()
        proc.communicate(timeout=5)
    except Exception:
        pass


class BaseSecurityTool(ABC):
    """Abstract base class implemented by every CyberAgent security tool."""

    name: str
    display_name: str
    category: str
    requires_active_approval: bool = False
    install_method: str = ""
    notes: str = ""

    def __init__(self, policy: Optional[SecurityPolicyManager] = None) -> None:
        self.policy = policy or SecurityPolicyManager()

    @abstractmethod
    def detect(self) -> ToolInfo:
        """Check tool availability and version."""

    @abstractmethod
    def run(
        self,
        *,
        target: str,
        intensity: str = "standard",
        timeout_seconds: int = 180,
        active_approved: bool = False,
        log_cb: Optional[Callable[[str], None]] = None,
    ) -> ToolExecutionResult:
        """Execute the tool against a validated target and return normalized findings."""

    def _emit_log(self, log_cb: Optional[Callable[[str], None]], line: str) -> None:
        if log_cb:
            log_cb(redact_text(line))
