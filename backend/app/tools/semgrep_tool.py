"""Semgrep SAST integration wrapper."""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Callable, List, Optional

from app.security.policy import SecurityPolicyError
from app.security.redactor import redact_text
from app.tools.base import (
    BaseSecurityTool,
    NormalizedFinding,
    ToolExecutionResult,
    ToolInfo,
    find_executable,
    normalize_severity,
    run_safe_subprocess,
)


class SemgrepTool(BaseSecurityTool):
    """Static Application Security Testing (SAST) powered by Semgrep."""

    name = "semgrep"
    display_name = "Semgrep"
    category = "sast"
    requires_active_approval = False
    install_method = "Install inside backend venv via: pip install semgrep (or see https://semgrep.dev/docs/installation/)."
    notes = "On Windows, Semgrep runs best with --metrics=off and local/custom rulesets if registry download is restricted."

    def _runner(self) -> Optional[List[str]]:
        """Prefer Python entrypoint in isolated local_tools/semgrep_venv to avoid FastAPI dependency clashes and unsigned exe shims."""
        isolated_py = Path(__file__).resolve().parents[3] / "local_tools" / "semgrep_venv" / "Scripts" / "python.exe"
        if isolated_py.is_file():
            return [
                str(isolated_py),
                "-c",
                "import sys; from semgrep.cli import cli; sys.argv=['semgrep', *sys.argv[1:]]; cli()",
            ]
        venv_scripts = Path(sys.executable).parent
        extra = [venv_scripts / "semgrep.exe", venv_scripts / "semgrep"]
        exe = find_executable(["semgrep.exe", "semgrep"], extra_paths=extra)
        if exe:
            return [str(exe)]
        return None

    def detect(self) -> ToolInfo:
        runner = self._runner()
        if not runner:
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
            proc = run_safe_subprocess([*runner, "--version"], timeout_seconds=30)
            out = (proc.stdout or proc.stderr).strip()
            if proc.returncode != 0 and not out:
                return ToolInfo(
                    name=self.name,
                    display_name=self.display_name,
                    category=self.category,
                    installed=False,
                    executable_path=runner[0],
                    status="error",
                    install_method=self.install_method,
                    notes=f"Semgrep check failed (exit {proc.returncode}).",
                )
            ver = out.splitlines()[0] if out else "unknown"
            return ToolInfo(
                name=self.name,
                display_name=self.display_name,
                category=self.category,
                installed=True,
                version=ver,
                executable_path=runner[0],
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
                executable_path=" ".join(runner),
                status="error",
                install_method=self.install_method,
                notes=f"Error checking version: {exc}",
            )

    def run(
        self,
        *,
        target: str,
        intensity: str = "standard",
        timeout_seconds: int = 240,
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

        runner = self._runner()
        if not runner:
            return ToolExecutionResult(
                tool_name=self.name,
                success=False,
                command_summary="semgrep (not installed)",
                error_message="Semgrep is not installed. See Tool Manager for installation instructions.",
                duration_seconds=time.monotonic() - start,
            )

        try:
            project_dir = self.policy.validate_workspace_path(target, must_exist=True)
        except SecurityPolicyError as exc:
            return ToolExecutionResult(
                tool_name=self.name,
                success=False,
                command_summary=f"semgrep {target}",
                error_message=str(exc),
                duration_seconds=time.monotonic() - start,
            )

        # Prefer local bundled rules file if present so scans work reliably offline on Windows
        local_rules = Path(__file__).resolve().parents[3] / "config" / "semgrep_local_rules.yml"
        config_arg = str(local_rules) if local_rules.is_file() else "auto"

        args = [
            *runner,
            "--config",
            config_arg,
            "--json",
            "--no-git-ignore",
            "--metrics=off",
            "--quiet",
            str(project_dir),
        ]
        log(f"Running Semgrep SAST ({Path(config_arg).name if local_rules.is_file() else 'auto'}) on {project_dir}")

        try:
            proc = run_safe_subprocess(args, timeout_seconds=timeout_seconds)
            if proc.stderr:
                log(proc.stderr[:1000])
            raw_out = (proc.stdout or "").strip()
            if not raw_out:
                if proc.returncode not in (0, 1):
                    return ToolExecutionResult(
                        tool_name=self.name,
                        success=False,
                        command_summary=f"semgrep --config {config_arg} --json {project_dir}",
                        log_output="\n".join(logs),
                        error_message=redact_text(proc.stderr or f"Semgrep exited with code {proc.returncode}"),
                        duration_seconds=time.monotonic() - start,
                    )
                log("Semgrep returned no findings.")
                return ToolExecutionResult(
                    tool_name=self.name,
                    success=True,
                    command_summary=f"semgrep --config {config_arg} --json {project_dir}",
                    findings=[],
                    log_output="\n".join(logs),
                    duration_seconds=time.monotonic() - start,
                )

            data = json.loads(raw_out)
            for item in data.get("results", []):
                check_id = str(item.get("check_id", "semgrep-rule"))
                extra = item.get("extra", {}) or {}
                meta = extra.get("metadata", {}) or {}
                msg = str(extra.get("message", check_id))
                sev = normalize_severity(extra.get("severity"))
                raw_path = str(item.get("path", "")).replace("\\", "/")
                try:
                    raw_path = str(Path(raw_path).resolve().relative_to(project_dir)).replace("\\", "/")
                except Exception:
                    pass
                start_line = (item.get("start") or {}).get("line")
                snippet = redact_text(str(extra.get("lines", "")))[:1000]

                cwe_val = None
                cwe_raw = meta.get("cwe")
                if isinstance(cwe_raw, list) and cwe_raw:
                    cwe_val = str(cwe_raw[0]).split(":")[0].strip()
                elif isinstance(cwe_raw, str):
                    cwe_val = cwe_raw.split(":")[0].strip()

                owasp_val = None
                owasp_raw = meta.get("owasp")
                if isinstance(owasp_raw, list) and owasp_raw:
                    owasp_val = str(owasp_raw[0])
                elif isinstance(owasp_raw, str):
                    owasp_val = owasp_raw

                findings.append(
                    NormalizedFinding(
                        title=msg[:200] if len(msg) > 10 else f"Semgrep: {check_id}",
                        severity=sev,
                        confidence=str(meta.get("confidence", "Medium")).title(),
                        detection_tool=self.name,
                        rule_id=check_id,
                        affected_location=raw_path,
                        line_number=int(start_line) if start_line is not None else None,
                        evidence=snippet,
                        technical_explanation=msg,
                        potential_impact=str(meta.get("impact", "Static analysis identified a potentially insecure coding pattern.")),
                        recommended_remediation=str(extra.get("fix", "Review the flagged code and replace the insecure pattern with a safe, validated alternative.")),
                        cwe_id=cwe_val,
                        owasp_category=owasp_val,
                    )
                )

            log(f"Semgrep scan finished: {len(findings)} finding(s).")
            return ToolExecutionResult(
                tool_name=self.name,
                success=True,
                command_summary=f"semgrep --config {Path(config_arg).name if local_rules.is_file() else 'auto'} --json {project_dir}",
                findings=findings,
                log_output="\n".join(logs),
                duration_seconds=time.monotonic() - start,
            )
        except Exception as exc:
            return ToolExecutionResult(
                tool_name=self.name,
                success=False,
                command_summary=f"semgrep {project_dir}",
                log_output="\n".join(logs),
                error_message=redact_text(str(exc)),
                duration_seconds=time.monotonic() - start,
            )
