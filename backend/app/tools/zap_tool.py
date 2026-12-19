"""OWASP ZAP integration wrapper (local API / CLI passive & approval-gated active scan)."""
from __future__ import annotations

import time
from pathlib import Path
from typing import Callable, List, Optional

import requests

from app.security.policy import SecurityPolicyError
from app.security.redactor import redact_text
from app.tools.base import (
    BaseSecurityTool,
    NormalizedFinding,
    ToolExecutionResult,
    ToolInfo,
    find_executable,
    normalize_severity,
)


class ZapTool(BaseSecurityTool):
    """Integrates with a locally installed or running OWASP ZAP instance."""

    name = "owasp_zap"
    display_name = "OWASP ZAP"
    category = "web"
    requires_active_approval = True
    install_method = "Official Windows installer (requires Java JRE): winget install --id ZAP.ZAP (https://www.zaproxy.org/download/)."
    notes = "Supports passive scanning via ZAP local daemon API (http://127.0.0.1:8080) and approval-gated active scanning."

    def __init__(self, policy=None, api_url: str = "http://127.0.0.1:8080") -> None:
        super().__init__(policy)
        self.api_url = api_url.rstrip("/")

    def _exe(self) -> Optional[Path]:
        return find_executable(
            ["zap.bat", "ZAP.exe", "zap.sh"],
            extra_paths=[
                Path(r"C:\Program Files\ZAP\Zed Attack Proxy\zap.bat"),
                Path(r"C:\Program Files\OWASP\Zed Attack Proxy\zap.bat"),
            ],
        )

    def _check_daemon(self) -> Optional[str]:
        try:
            resp = requests.get(f"{self.api_url}/JSON/core/view/version/", timeout=3)
            if resp.status_code == 200:
                return str(resp.json().get("version", "running"))
        except Exception:
            return None
        return None

    def detect(self) -> ToolInfo:
        daemon_ver = self._check_daemon()
        exe = self._exe()
        if daemon_ver:
            return ToolInfo(
                name=self.name,
                display_name=self.display_name,
                category=self.category,
                installed=True,
                version=f"{daemon_ver} (API active)",
                executable_path=str(exe) if exe else self.api_url,
                status="available",
                install_method=self.install_method,
                notes=self.notes,
            )
        if exe:
            return ToolInfo(
                name=self.name,
                display_name=self.display_name,
                category=self.category,
                installed=True,
                version="installed (daemon stopped)",
                executable_path=str(exe),
                status="available",
                install_method=self.install_method,
                notes="Start ZAP daemon on 127.0.0.1:8080 (API mode) before running web scans.",
            )
        return ToolInfo(
            name=self.name,
            display_name=self.display_name,
            category=self.category,
            installed=False,
            status="requires_elevation",
            install_method=self.install_method,
            notes=self.notes,
        )

    def run(
        self,
        *,
        target: str,
        intensity: str = "passive",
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

        try:
            url = self.policy.validate_target_url(target)
            if intensity != "passive":
                self.policy.enforce_approval(active_approved, f"OWASP ZAP active scan against {url}")
        except SecurityPolicyError as exc:
            return ToolExecutionResult(
                tool_name=self.name,
                success=False,
                command_summary=f"owasp_zap {target}",
                error_message=str(exc),
                duration_seconds=time.monotonic() - start,
            )

        daemon_ver = self._check_daemon()
        if not daemon_ver:
            return ToolExecutionResult(
                tool_name=self.name,
                success=False,
                command_summary=f"owasp_zap {url} (daemon unavailable)",
                error_message=(
                    f"OWASP ZAP daemon API is not running at {self.api_url}. "
                    "Install OWASP ZAP (requires Java JRE) and start it in daemon mode bound to 127.0.0.1:8080."
                ),
                duration_seconds=time.monotonic() - start,
            )

        log(f"Connected to OWASP ZAP daemon v{daemon_ver}. Starting spider on {url}")
        try:
            # 1. Spider target
            sp = requests.get(f"{self.api_url}/JSON/spider/action/scan/", params={"url": url}, timeout=15)
            sp.raise_for_status()
            scan_id = sp.json().get("scan")
            deadline = time.monotonic() + min(timeout_seconds, 120)
            while time.monotonic() < deadline:
                st = requests.get(
                    f"{self.api_url}/JSON/spider/view/status/", params={"scanId": scan_id}, timeout=10
                ).json()
                pct = int(st.get("status", 0))
                log(f"ZAP spider status: {pct}%")
                if pct >= 100:
                    break
                time.sleep(2)

            # 2. Wait briefly for passive scan queue to drain
            while time.monotonic() < deadline:
                ps = requests.get(f"{self.api_url}/JSON/pscan/view/recordsToScan/", timeout=10).json()
                remaining = int(ps.get("recordsToScan", 0))
                if remaining <= 0:
                    break
                log(f"ZAP passive scan records remaining: {remaining}")
                time.sleep(2)

            # 3. Optional active scan (explicit approval already enforced above)
            if intensity != "passive" and active_approved:
                log(f"Starting approved ZAP active scan on {url}")
                as_resp = requests.get(
                    f"{self.api_url}/JSON/ascan/action/scan/",
                    params={"url": url, "recurse": "true"},
                    timeout=15,
                )
                as_resp.raise_for_status()
                as_id = as_resp.json().get("scan")
                while time.monotonic() < start + timeout_seconds:
                    ast = requests.get(
                        f"{self.api_url}/JSON/ascan/view/status/", params={"scanId": as_id}, timeout=10
                    ).json()
                    pct = int(ast.get("status", 0))
                    log(f"ZAP active scan status: {pct}%")
                    if pct >= 100:
                        break
                    time.sleep(3)

            # 4. Collect alerts
            alerts_resp = requests.get(
                f"{self.api_url}/JSON/core/view/alerts/", params={"baseurl": url}, timeout=20
            )
            alerts_resp.raise_for_status()
            for alert in alerts_resp.json().get("alerts", []):
                cwe_raw = str(alert.get("cweid", "")).strip()
                cwe_val = f"CWE-{cwe_raw}" if cwe_raw and cwe_raw != "-1" and cwe_raw != "0" else None
                findings.append(
                    NormalizedFinding(
                        title=str(alert.get("alert") or alert.get("name") or "ZAP Alert"),
                        severity=normalize_severity(alert.get("risk")),
                        confidence=str(alert.get("confidence", "Medium")).title(),
                        detection_tool=self.name,
                        rule_id=f"zap.{alert.get('pluginId', 'unknown')}",
                        affected_location=str(alert.get("url", url)),
                        evidence=redact_text(str(alert.get("evidence") or alert.get("param") or "")[:800]),
                        technical_explanation=str(alert.get("description", ""))[:1200],
                        potential_impact=f"Detected by OWASP ZAP (risk: {alert.get('risk', 'unknown')}).",
                        recommended_remediation=str(alert.get("solution", "Follow OWASP remediation guidance."))[:1200],
                        cwe_id=cwe_val,
                    )
                )

            log(f"OWASP ZAP finished: {len(findings)} alert(s).")
            return ToolExecutionResult(
                tool_name=self.name,
                success=True,
                command_summary=f"owasp_zap {intensity} scan {url}",
                findings=findings,
                log_output="\n".join(logs),
                duration_seconds=time.monotonic() - start,
            )
        except Exception as exc:
            return ToolExecutionResult(
                tool_name=self.name,
                success=False,
                command_summary=f"owasp_zap {url}",
                log_output="\n".join(logs),
                error_message=redact_text(str(exc)),
                duration_seconds=time.monotonic() - start,
            )
