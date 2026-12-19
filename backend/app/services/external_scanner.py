"""Stage 4: External Security Scanning service with strict authorization, scope, and DNS rebinding checks."""
from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from sqlalchemy.orm import Session

from app.database.session import SessionLocal
from app.models.entities import ExternalFinding, ExternalScanRun, ExternalTarget
from app.security.external_validator import (
    ExternalTargetValidationError,
    is_asset_in_scope,
    resolve_and_validate_dns,
)
from app.security.policy import SecurityPolicyManager
from app.security.redactor import redact_text
from app.services.audit import record_audit_event
from app.tools.base import NormalizedFinding
from app.tools.manager import ToolManager

SCAN_PROFILES: Dict[str, Dict[str, Any]] = {
    "safe_discovery": {
        "label": "Safe Discovery",
        "description": "Limited Nmap TCP connect discovery and basic service identification (no vuln/exploit scripts).",
        "tools": ["nmap"],
        "requires_confirmation": False,
    },
    "web_baseline": {
        "label": "Web Baseline",
        "description": "Passive HTTP security header analysis and OWASP ZAP baseline/passive scan.",
        "tools": ["http_inspector", "owasp_zap"],
        "requires_confirmation": False,
    },
    "comprehensive": {
        "label": "Comprehensive Assessment",
        "description": "Combines Safe Discovery and Web Baseline. Requires explicit user confirmation.",
        "tools": ["nmap", "http_inspector", "owasp_zap"],
        "requires_confirmation": True,
    },
    "local_source": {
        "label": "Local Source Code Assessment",
        "description": "Workspace-restricted Semgrep, Gitleaks, and Trivy analysis.",
        "tools": ["semgrep", "gitleaks", "trivy"],
        "requires_confirmation": False,
    },
}


class ExternalScanConflictError(RuntimeError):
    """Raised when an external scan is already running."""


class ExternalScannerService:
    """Executes one authorized external scan at a time using predefined safe tool wrappers."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._active_run_id: Optional[int] = None
        self._cancel_requested: bool = False

    def request_stop(self, scan_id: int) -> bool:
        if self._active_run_id == scan_id:
            self._cancel_requested = True
            return True
        return False

    @staticmethod
    def _validate_target_and_scope(target: ExternalTarget, profile: str, active_confirmed: bool) -> Dict[str, Any]:
        if profile not in SCAN_PROFILES:
            raise ExternalTargetValidationError(f"Unsupported scan profile: '{profile}'.")

        if SCAN_PROFILES[profile]["requires_confirmation"] and not active_confirmed:
            raise ExternalTargetValidationError(
                f"Profile '{SCAN_PROFILES[profile]['label']}' requires explicit user confirmation."
            )

        if not target.authorization or target.authorization.authorization_status != "approved":
            raise ExternalTargetValidationError(
                "Target authorization is not 'approved'. Scanning is blocked."
            )

        scope_dict = {
            "approved_hostnames": json.loads(target.scope.approved_hostnames_json or "[]") if target.scope else [],
            "approved_ips": json.loads(target.scope.approved_ips_json or "[]") if target.scope else [],
            "approved_ports": json.loads(target.scope.approved_ports_json or "[]") if target.scope else [],
            "approved_paths": json.loads(target.scope.approved_paths_json or "[]") if target.scope else [],
            "excluded_hostnames": json.loads(target.scope.excluded_hostnames_json or "[]") if target.scope else [],
            "excluded_ips": json.loads(target.scope.excluded_ips_json or "[]") if target.scope else [],
            "excluded_paths": json.loads(target.scope.excluded_paths_json or "[]") if target.scope else [],
        }

        if target.target_type == "url":
            parsed = urlparse(target.normalized_target)
            host = parsed.hostname or ""
            in_scope, reason = is_asset_in_scope(hostname=host, path=parsed.path or "/", scope=scope_dict)
            if not in_scope:
                raise ExternalTargetValidationError(f"Scope check failed: {reason}")
            resolve_and_validate_dns(host)
            return {"host": host, "url": target.normalized_target}
        elif target.target_type == "domain":
            host = target.normalized_target
            in_scope, reason = is_asset_in_scope(hostname=host, scope=scope_dict)
            if not in_scope:
                raise ExternalTargetValidationError(f"Scope check failed: {reason}")
            resolve_and_validate_dns(host)
            return {"host": host, "url": f"https://{host}/"}
        else:
            ip = target.normalized_target
            in_scope, reason = is_asset_in_scope(ip=ip, scope=scope_dict)
            if not in_scope:
                raise ExternalTargetValidationError(f"Scope check failed: {reason}")
            return {"host": ip, "url": f"http://{ip}/"}

    def start_scan(
        self,
        db: Session,
        *,
        target: ExternalTarget,
        profile: str,
        active_confirmed: bool,
    ) -> ExternalScanRun:
        with self._lock:
            if self._active_run_id is not None:
                raise ExternalScanConflictError(
                    f"External scan #{self._active_run_id} is already running."
                )

            resolved = self._validate_target_and_scope(target, profile, active_confirmed)
            tools = SCAN_PROFILES[profile]["tools"]

            run = ExternalScanRun(
                target_id=target.id,
                profile=profile,
                status="pending",
                current_stage="queued",
                active_confirmed=active_confirmed,
                selected_tools_json=json.dumps(tools),
            )
            db.add(run)
            db.commit()
            db.refresh(run)

            record_audit_event(
                db,
                event_type="external_scan_started",
                target=target.normalized_target,
                status="info",
                details={"scan_id": run.id, "profile": profile, "tools": tools, "active_confirmed": active_confirmed},
            )

            self._active_run_id = run.id
            self._cancel_requested = False

            t = threading.Thread(
                target=self._worker,
                args=(run.id, resolved["host"], resolved["url"], active_confirmed),
                daemon=True,
                name=f"cyberagent-ext-scan-{run.id}",
            )
            t.start()
            return run

    def _worker(self, run_id: int, host: str, url: str, active_confirmed: bool) -> None:
        t0 = time.monotonic()
        db = SessionLocal()
        logs: List[str] = []
        try:
            run = db.get(ExternalScanRun, run_id)
            if not run:
                return
            target = db.get(ExternalTarget, run.target_id)
            if not target:
                return

            run.status = "running"
            run.started_at = datetime.now(timezone.utc)
            run.current_stage = "executing"
            db.commit()

            # Allowlist only the validated target host for this authorized external run
            policy = SecurityPolicyManager(allow_external_targets=True)
            tm = ToolManager(policy)
            tools = json.loads(run.selected_tools_json or "[]")
            seen_fps: set[str] = set()
            saved_count = 0
            completed_ok = 0
            failed_count = 0

            for tool_name in tools:
                if self._cancel_requested:
                    logs.append(f"[{tool_name}] Skipped due to user stop request.")
                    break

                tool = tm.get_tool(tool_name)
                if not tool:
                    logs.append(f"[{tool_name}] Not registered.")
                    failed_count += 1
                    continue

                info = tool.detect()
                if not info.installed:
                    logs.append(f"[{tool_name}] Not installed ({info.status}).")
                    failed_count += 1
                    continue

                run.active_tool = tool_name
                run.current_stage = f"running_{tool_name}"
                db.commit()

                tool_target = host if tool_name == "nmap" else url
                intensity = "passive" if (tool_name == "owasp_zap" and not active_confirmed) else "standard"

                res = tool.run(
                    target=tool_target,
                    intensity=intensity,
                    timeout_seconds=120,
                    active_approved=True if tool_name == "nmap" else active_confirmed,
                )
                logs.append(f"[{tool_name}] success={res.success} findings={len(res.findings)}")
                if res.error_message:
                    logs.append(f"[{tool_name}] error: {redact_text(res.error_message)}")

                if res.success:
                    completed_ok += 1
                    for nf in res.findings:
                        fp = nf.compute_fingerprint()
                        if fp in seen_fps:
                            continue
                        seen_fps.add(fp)
                        db.add(
                            ExternalFinding(
                                scan_id=run.id,
                                target_id=target.id,
                                fingerprint=fp,
                                title=redact_text(nf.title)[:300],
                                description=redact_text(nf.technical_explanation),
                                severity=nf.severity,
                                confidence=nf.confidence,
                                affected_asset=redact_text(nf.affected_location)[:500],
                                evidence=redact_text(nf.evidence),
                                source_tool=nf.detection_tool,
                                cwe_id=nf.cwe_id,
                                owasp_category=nf.owasp_category,
                                recommendation=redact_text(nf.recommended_remediation),
                            )
                        )
                        saved_count += 1
                    db.commit()
                else:
                    failed_count += 1

            run.findings_count = saved_count
            run.log_output = "\n".join(logs)[:15000]
            run.active_tool = None
            run.completed_at = datetime.now(timezone.utc)
            run.duration_seconds = round(time.monotonic() - t0, 2)
            if self._cancel_requested:
                run.status = "cancelled"
            elif failed_count > 0 and completed_ok == 0:
                run.status = "failed"
            elif failed_count > 0:
                run.status = "partial"
            else:
                run.status = "completed"
            run.current_stage = run.status
            db.commit()
        except Exception as exc:
            try:
                run = db.get(ExternalScanRun, run_id)
                if run:
                    run.status = "failed"
                    run.current_stage = "failed"
                    run.error_message = redact_text(str(exc))
                    run.completed_at = datetime.now(timezone.utc)
                    run.duration_seconds = round(time.monotonic() - t0, 2)
                    db.commit()
            except Exception:
                pass
        finally:
            db.close()
            with self._lock:
                self._active_run_id = None
                self._cancel_requested = False


external_scanner = ExternalScannerService()
