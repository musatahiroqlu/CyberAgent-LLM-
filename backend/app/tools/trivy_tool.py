"""Trivy filesystem, dependency, misconfiguration, and secret scanner wrapper."""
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
    normalize_severity,
    run_safe_subprocess,
)


class TrivyTool(BaseSecurityTool):
    """Filesystem/SCA/misconfiguration scanner via official Trivy CLI."""

    name = "trivy"
    display_name = "Trivy"
    category = "dependency"
    requires_active_approval = False
    install_method = "Official Trivy Windows release zip extracted to local_tools/trivy/ (https://github.com/aquasecurity/trivy/releases)."
    notes = "Supports vulnerability (SCA), misconfiguration, and secret scanning with strict secret redaction."

    def _exe(self) -> Optional[Path]:
        return find_executable(["trivy.exe", "trivy"])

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
            proc = run_safe_subprocess([str(exe), "--version"], timeout_seconds=15)
            first_line = (proc.stdout or proc.stderr).strip().splitlines()[0] if (proc.stdout or proc.stderr).strip() else "unknown"
            return ToolInfo(
                name=self.name,
                display_name=self.display_name,
                category=self.category,
                installed=True,
                version=first_line,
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

        exe = self._exe()
        if not exe:
            return ToolExecutionResult(
                tool_name=self.name,
                success=False,
                command_summary="trivy (not installed)",
                error_message="Trivy is not installed. Use Tool Manager to install it.",
                duration_seconds=time.monotonic() - start,
            )

        try:
            project_dir = self.policy.validate_workspace_path(target, must_exist=True)
        except SecurityPolicyError as exc:
            return ToolExecutionResult(
                tool_name=self.name,
                success=False,
                command_summary=f"trivy fs {target}",
                error_message=str(exc),
                duration_seconds=time.monotonic() - start,
            )

        settings.temp_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            suffix=".json", dir=str(settings.temp_dir), delete=False
        ) as tmp:
            report_file = Path(tmp.name)

        scanners = "vuln,misconfig,secret" if intensity != "passive" else "misconfig,secret"
        args = [
            str(exe),
            "fs",
            "--scanners",
            scanners,
            "--format",
            "json",
            "--output",
            str(report_file),
            "--quiet",
            str(project_dir),
        ]
        log(f"Running Trivy ({scanners}) on {project_dir}")

        try:
            proc = run_safe_subprocess(args, timeout_seconds=timeout_seconds)
            if proc.stderr:
                log(proc.stderr[:1000])
            if not report_file.exists() or not report_file.read_text(encoding="utf-8", errors="replace").strip():
                if proc.returncode != 0:
                    return ToolExecutionResult(
                        tool_name=self.name,
                        success=False,
                        command_summary=f"trivy fs --scanners {scanners} {project_dir}",
                        log_output="\n".join(logs),
                        error_message=redact_text(proc.stderr or f"Trivy exited with code {proc.returncode}"),
                        duration_seconds=time.monotonic() - start,
                    )
                log("Trivy returned no findings.")
                return ToolExecutionResult(
                    tool_name=self.name,
                    success=True,
                    command_summary=f"trivy fs --scanners {scanners} {project_dir}",
                    findings=[],
                    log_output="\n".join(logs),
                    duration_seconds=time.monotonic() - start,
                )

            data = json.loads(report_file.read_text(encoding="utf-8", errors="replace"))
            for result in data.get("Results") or []:
                rel_target = str(result.get("Target", "")).replace("\\", "/")

                # Vulnerabilities
                for vuln in result.get("Vulnerabilities") or []:
                    vuln_id = str(vuln.get("VulnerabilityID", "UNKNOWN"))
                    pkg = str(vuln.get("PkgName", "package"))
                    installed = str(vuln.get("InstalledVersion", ""))
                    fixed = str(vuln.get("FixedVersion", ""))
                    cvss_score = None
                    cvss_map = vuln.get("CVSS") or {}
                    for source in ("nvd", "ghsa", "redhat"):
                        if isinstance(cvss_map.get(source), dict) and cvss_map[source].get("V3Score") is not None:
                            cvss_score = float(cvss_map[source]["V3Score"])
                            break
                    cwe_ids = vuln.get("CweIDs") or []
                    cwe_val = str(cwe_ids[0]) if cwe_ids else None
                    remediation = f"Upgrade '{pkg}' from {installed} to {fixed}." if fixed else f"Evaluate upgrade or mitigation options for '{pkg}' ({installed})."
                    findings.append(
                        NormalizedFinding(
                            title=f"{vuln_id}: {pkg} ({installed})",
                            severity=normalize_severity(vuln.get("Severity")),
                            confidence="High",
                            detection_tool=self.name,
                            rule_id=f"trivy.vuln.{vuln_id}",
                            affected_location=rel_target,
                            evidence=redact_text(f"Package: {pkg}@{installed}; Fixed: {fixed or 'none reported'}"),
                            technical_explanation=str(vuln.get("Title") or vuln.get("Description") or vuln_id)[:1000],
                            potential_impact=str(vuln.get("Description") or "Known vulnerability in third-party dependency.")[:1000],
                            recommended_remediation=remediation,
                            cvss_score=cvss_score,
                            cwe_id=cwe_val,
                            owasp_category="A06:2021 - Vulnerable and Outdated Components",
                        )
                    )

                # Misconfigurations
                for mis in result.get("Misconfigurations") or []:
                    mis_id = str(mis.get("ID", "MISCONFIG"))
                    findings.append(
                        NormalizedFinding(
                            title=f"Misconfiguration: {mis.get('Title', mis_id)}",
                            severity=normalize_severity(mis.get("Severity")),
                            confidence="High",
                            detection_tool=self.name,
                            rule_id=f"trivy.misconfig.{mis_id}",
                            affected_location=rel_target,
                            line_number=(mis.get("CauseMetadata") or {}).get("StartLine"),
                            evidence=redact_text(str(mis.get("Message") or "")[:600]),
                            technical_explanation=str(mis.get("Description") or mis.get("Message") or ""),
                            potential_impact="Insecure configuration can weaken defense-in-depth or expose services.",
                            recommended_remediation=str(mis.get("Resolution") or "Apply hardened configuration defaults."),
                            owasp_category="A05:2021 - Security Misconfiguration",
                        )
                    )

                # Secrets (strictly redacted)
                for sec in result.get("Secrets") or []:
                    rule_id = str(sec.get("RuleID", "secret"))
                    findings.append(
                        NormalizedFinding(
                            title=f"Exposed Secret (Trivy): {sec.get('Title', rule_id)}",
                            severity=normalize_severity(sec.get("Severity") or "High"),
                            confidence="High",
                            detection_tool=self.name,
                            rule_id=f"trivy.secret.{rule_id}",
                            affected_location=rel_target,
                            line_number=sec.get("StartLine"),
                            evidence=f"Rule '{rule_id}' matched redacted value: {redact_secret_value(str(sec.get('Match', '')))}",
                            technical_explanation=f"Trivy detected a hardcoded secret matching '{rule_id}'.",
                            potential_impact="Exposed secrets may permit unauthorized access to services or data.",
                            recommended_remediation="Rotate the exposed secret and move it to environment variables or a secret manager.",
                            cwe_id="CWE-798",
                            owasp_category="A07:2021 - Identification and Authentication Failures",
                        )
                    )

            log(f"Trivy scan finished: {len(findings)} finding(s).")
            return ToolExecutionResult(
                tool_name=self.name,
                success=True,
                command_summary=f"trivy fs --scanners {scanners} {project_dir}",
                findings=findings,
                log_output="\n".join(logs),
                duration_seconds=time.monotonic() - start,
            )
        except Exception as exc:
            return ToolExecutionResult(
                tool_name=self.name,
                success=False,
                command_summary=f"trivy fs {project_dir}",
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
