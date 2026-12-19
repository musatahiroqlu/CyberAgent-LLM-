"""Gitleaks secret detection wrapper with mandatory secret redaction."""
from __future__ import annotations

import json
import tempfile
import time
from pathlib import Path
from typing import Callable, List, Optional

from app.core.config import settings
from app.security.policy import SecurityPolicyError
from app.security.redactor import redact_secret_value, redact_text
from app.tools.base import (
    BaseSecurityTool,
    NormalizedFinding,
    ToolExecutionResult,
    ToolInfo,
    find_executable,
    run_safe_subprocess,
)


class GitleaksTool(BaseSecurityTool):
    """Detects hardcoded secrets, API keys, tokens, and credentials via Gitleaks."""

    name = "gitleaks"
    display_name = "Gitleaks"
    category = "secrets"
    requires_active_approval = False
    install_method = "Official Gitleaks Windows release zip extracted to local_tools/gitleaks/ (https://github.com/gitleaks/gitleaks/releases)."
    notes = "All detected secret values are strictly redacted before logging, storage, or reporting."

    def _exe(self) -> Optional[Path]:
        return find_executable(["gitleaks.exe", "gitleaks"])

    def detect(self) -> ToolInfo:
        exe = self._exe()
        if not exe:
            return ToolInfo(
                name=self.name,
                display_name=self.display_name,
                category=self.category,
                installed=False,
                status="missing",
                install_method=self.install_method,
                notes=self.notes,
            )
        try:
            proc = run_safe_subprocess([str(exe), "version"], timeout_seconds=15)
            ver = (proc.stdout or proc.stderr).strip().splitlines()[0] if (proc.stdout or proc.stderr).strip() else "unknown"
            return ToolInfo(
                name=self.name,
                display_name=self.display_name,
                category=self.category,
                installed=True,
                version=ver,
                executable_path=str(exe),
                status="available",
                install_method=self.install_method,
                notes=self.notes,
            )
        except Exception as exc:
            return ToolInfo(
                name=self.name,
                display_name=self.display_name,
                category=self.category,
                installed=True,
                executable_path=str(exe),
                status="error",
                install_method=self.install_method,
                notes=f"Error checking version: {exc}",
            )

    def run(
        self,
        *,
        target: str,
        intensity: str = "standard",
        timeout_seconds: int = 180,
        active_approved: bool = False,
        log_cb: Optional[Callable[[str], None]] = None,
    ) -> ToolExecutionResult:
        start = time.monotonic()
        logs: List[str] = []
        findings: List[NormalizedFinding] = []

        def log(msg: str) -> None:
            safe = redact_text(msg)
            logs.append(safe)
            self._emit_log(log_cb, safe)

        exe = self._exe()
        if not exe:
            return ToolExecutionResult(
                tool_name=self.name,
                success=False,
                command_summary="gitleaks (not installed)",
                error_message="Gitleaks is not installed. Use Tool Manager to install it.",
                duration_seconds=time.monotonic() - start,
            )

        try:
            project_dir = self.policy.validate_workspace_path(target, must_exist=True)
        except SecurityPolicyError as exc:
            return ToolExecutionResult(
                tool_name=self.name,
                success=False,
                command_summary=f"gitleaks {target}",
                error_message=str(exc),
                duration_seconds=time.monotonic() - start,
            )

        settings.temp_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            suffix=".json", dir=str(settings.temp_dir), delete=False
        ) as tmp:
            report_file = Path(tmp.name)

        try:
            args = [
                str(exe),
                "detect",
                "--source",
                str(project_dir),
                "--no-git",
                "--redact",
                "--report-format",
                "json",
                "--report-path",
                str(report_file),
                "--exit-code",
                "0",
            ]
            log(f"Running Gitleaks secret scan on {project_dir}")
            proc = run_safe_subprocess(args, timeout_seconds=timeout_seconds)
            if proc.returncode != 0 and not report_file.exists():
                return ToolExecutionResult(
                    tool_name=self.name,
                    success=False,
                    command_summary=f"gitleaks detect --source {project_dir} --no-git --redact",
                    log_output="\n".join(logs),
                    error_message=redact_text(proc.stderr or proc.stdout or f"Exit code {proc.returncode}"),
                    duration_seconds=time.monotonic() - start,
                )

            raw_text = report_file.read_text(encoding="utf-8", errors="replace").strip() if report_file.exists() else ""
            if raw_text:
                items = json.loads(raw_text)
                if isinstance(items, list):
                    for item in items:
                        rule_id = str(item.get("RuleID", "generic-secret"))
                        desc = str(item.get("Description", f"Potential secret detected ({rule_id})"))
                        file_path = str(item.get("File", "")).replace("\\", "/")
                        try:
                            file_path = str(Path(file_path).resolve().relative_to(project_dir)).replace("\\", "/")
                        except Exception:
                            pass
                        line_no = item.get("StartLine")
                        redacted_match = redact_secret_value(str(item.get("Secret") or item.get("Match") or ""), keep_prefix=3)
                        findings.append(
                            NormalizedFinding(
                                title=f"Exposed Secret: {desc}",
                                severity="High",
                                confidence="High",
                                detection_tool=self.name,
                                rule_id=f"gitleaks.{rule_id}",
                                affected_location=file_path,
                                line_number=int(line_no) if line_no is not None else None,
                                evidence=f"Rule '{rule_id}' matched redacted value: {redacted_match}",
                                technical_explanation=f"Gitleaks identified a hardcoded credential or token matching rule '{rule_id}'.",
                                potential_impact="Hardcoded secrets can be extracted from source code or version control, granting unauthorized access to systems or APIs.",
                                recommended_remediation="Revoke and rotate the exposed credential immediately, remove it from source code, and load secrets from environment variables or a secret manager.",
                                cwe_id="CWE-798",
                                owasp_category="A07:2021 - Identification and Authentication Failures",
                            )
                        )
            log(f"Gitleaks scan finished: {len(findings)} secret finding(s) (all values redacted).")
            return ToolExecutionResult(
                tool_name=self.name,
                success=True,
                command_summary=f"gitleaks detect --source {project_dir} --no-git --redact",
                findings=findings,
                log_output="\n".join(logs),
                duration_seconds=time.monotonic() - start,
            )
        except Exception as exc:
            return ToolExecutionResult(
                tool_name=self.name,
                success=False,
                command_summary=f"gitleaks detect --source {project_dir}",
                log_output="\n".join(logs),
                error_message=redact_text(str(exc)),
                duration_seconds=time.monotonic() - start,
            )
        finally:
            try:
                if report_file.exists():
                    report_file.unlink()
            except OSError:
                pass
