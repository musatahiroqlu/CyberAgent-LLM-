"""Nmap local network & service exposure scanner wrapper."""
from __future__ import annotations

import time
import xml.etree.ElementTree as ET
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
    run_safe_subprocess,
)


class NmapTool(BaseSecurityTool):
    """Port and service discovery wrapper strictly scoped to localhost/authorized local targets."""

    name = "nmap"
    display_name = "Nmap"
    category = "network"
    requires_active_approval = True
    install_method = "Official Windows installer (requires admin + Npcap): winget install --id Insecure.Nmap (https://nmap.org/download.html)."
    notes = "Requires administrator privileges on Windows to install Npcap. Scoped strictly to localhost/127.0.0.1 by default."

    def _exe(self) -> Optional[Path]:
        return find_executable(
            ["nmap.exe", "nmap"],
            extra_paths=[
                Path(r"C:\Program Files (x86)\Nmap\nmap.exe"),
                Path(r"C:\Program Files\Nmap\nmap.exe"),
            ],
        )

    def detect(self) -> ToolInfo:
        exe = self._exe()
        if not exe:
            return ToolInfo(
                name=self.name,
                display_name=self.display_name,
                category=self.category,
                installed=False,
                status="requires_elevation",
                install_method=self.install_method,
                notes=self.notes,
            )
        try:
            proc = run_safe_subprocess([str(exe), "--version"], timeout_seconds=15)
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
        ports: Optional[str] = None,
    ) -> ToolExecutionResult:
        """Run a TCP connect scan. ``ports`` (e.g. "80,443,8000-8010") restricts the scan to
        an approved port scope; without it the port set depends on ``intensity``."""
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
                command_summary="nmap (not installed)",
                error_message="Nmap is not installed. Official Windows installation requires admin approval for Npcap.",
                duration_seconds=time.monotonic() - start,
            )

        try:
            self.policy.enforce_approval(active_approved, f"Nmap active scan against {target}")
            host = self.policy.validate_target_host(target)
            port_spec = self.policy.validate_port_spec(ports) if ports else None
        except SecurityPolicyError as exc:
            return ToolExecutionResult(
                tool_name=self.name,
                success=False,
                command_summary=f"nmap {target}",
                error_message=str(exc),
                duration_seconds=time.monotonic() - start,
            )

        # TCP connect scan (-sT) works without raw socket privileges on Windows.
        # --host-timeout makes nmap give up on its own *before* our subprocess timeout,
        # so the run ends with a clear "host timeout" instead of a killed process.
        host_timeout = max(20, int(timeout_seconds) - 20)
        common = ["-sT", "-Pn", "--max-retries", "2", "--host-timeout", f"{host_timeout}s"]
        if port_spec:
            port_args = ["-p", port_spec]
        elif intensity == "passive":
            port_args = ["-p", "80,443,3000,5000,5173,8000,8080,11434"]
        elif intensity == "deep":
            port_args = ["--top-ports", "200"]
        else:
            port_args = ["--top-ports", "50"]
        version_args = [] if intensity == "passive" else ["-sV", "--version-light"]
        args = [str(exe), *common, *version_args, *port_args, "-oX", "-", host]

        cmd_summary = " ".join(["nmap"] + args[1:])
        log(f"Running {cmd_summary}")

        try:
            proc = run_safe_subprocess(args, timeout_seconds=timeout_seconds)
            if proc.returncode != 0 and "<nmaprun" not in (proc.stdout or ""):
                return ToolExecutionResult(
                    tool_name=self.name,
                    success=False,
                    command_summary=cmd_summary,
                    log_output="\n".join(logs),
                    error_message=redact_text(proc.stderr or proc.stdout or f"Nmap exited with {proc.returncode}"),
                    duration_seconds=time.monotonic() - start,
                )

            root = ET.fromstring(proc.stdout)
            combined = f"{proc.stdout}\n{proc.stderr}".lower()
            if not root.findall("host") and ("host timeout" in combined or "due to host timeout" in combined):
                return ToolExecutionResult(
                    tool_name=self.name,
                    success=False,
                    command_summary=cmd_summary,
                    log_output="\n".join(logs),
                    error_message=(
                        f"Nmap gave up on {host} after the {host_timeout}s host timeout. "
                        "Narrow the approved port scope or raise the nmap timeout."
                    ),
                    duration_seconds=time.monotonic() - start,
                )
            for host_el in root.findall("host"):
                addr_el = host_el.find("address")
                ip_addr = addr_el.attrib.get("addr", host) if addr_el is not None else host
                ports_el = host_el.find("ports")
                if ports_el is None:
                    continue
                for port_el in ports_el.findall("port"):
                    state_el = port_el.find("state")
                    if state_el is None or state_el.attrib.get("state") != "open":
                        continue
                    port_id = port_el.attrib.get("portid", "")
                    proto = port_el.attrib.get("protocol", "tcp")
                    svc_el = port_el.find("service")
                    svc_name = svc_el.attrib.get("name", "unknown") if svc_el is not None else "unknown"
                    product = svc_el.attrib.get("product", "") if svc_el is not None else ""
                    version = svc_el.attrib.get("version", "") if svc_el is not None else ""
                    svc_desc = " ".join(x for x in (svc_name, product, version) if x).strip()

                    severity = "Informational"
                    if port_id in ("21", "23", "445", "3389", "27017", "6379"):
                        severity = "Medium"

                    findings.append(
                        NormalizedFinding(
                            title=f"Open {proto.upper()} Port {port_id} ({svc_name})",
                            severity=severity,
                            confidence="High",
                            detection_tool=self.name,
                            rule_id=f"nmap.open-port.{proto}.{port_id}",
                            affected_location=f"{ip_addr}:{port_id}/{proto}",
                            evidence=f"State: open; Service: {svc_desc}",
                            technical_explanation=f"Network scan detected listening {proto.upper()} service on port {port_id} ({svc_desc}).",
                            potential_impact="Every listening port increases the attack surface; unnecessary or unauthenticated services should be restricted to loopback or disabled.",
                            recommended_remediation="Confirm this service is required, bind local-only services to 127.0.0.1, and keep software updated.",
                            cwe_id="CWE-200" if severity == "Informational" else "CWE-284",
                            owasp_category="A05:2021 - Security Misconfiguration",
                        )
                    )

            log(f"Nmap scan finished: {len(findings)} open port(s) reported.")
            return ToolExecutionResult(
                tool_name=self.name,
                success=True,
                command_summary=cmd_summary,
                findings=findings,
                log_output="\n".join(logs),
                duration_seconds=time.monotonic() - start,
            )
        except Exception as exc:
            return ToolExecutionResult(
                tool_name=self.name,
                success=False,
                command_summary=cmd_summary,
                log_output="\n".join(logs),
                error_message=redact_text(str(exc)),
                duration_seconds=time.monotonic() - start,
            )
