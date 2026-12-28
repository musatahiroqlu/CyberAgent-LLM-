"""Stage 4: External Security Scanning with strict authorization, scope and DNS rebinding checks.

One authorized external scan runs at a time in a background thread. Compared with the
first version this worker:

* allows only the authorized host through the tool policy (not "any external host"),
* restricts nmap to the target's approved ports when a port scope is set,
* re-resolves DNS before every tool so a rebinding to a private IP aborts the run,
* writes the log incrementally so polling clients see progress live,
* stops the running tool on user request (subprocess killed, ZAP polling interrupted),
* reports tools that cannot run (not installed, ZAP daemon down) as skipped, not failed.
"""
from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from sqlalchemy.orm import Session

from app.agent.finding_analyzer import FindingAnalyzer
from app.agent.ollama_client import OllamaClient
from app.core.cancellation import cancellation_scope
from app.core.config import settings
from app.core.logging_utils import logger
from app.database.session import SessionLocal
from app.models.entities import ExternalFinding, ExternalScanRun, ExternalTarget
from app.security.external_validator import (
    ExternalTargetValidationError,
    is_asset_in_scope,
    resolve_and_validate_dns,
)
from app.security.policy import SecurityPolicyManager
from app.security.redactor import redact_text
from app.services import external_findings as ext_findings
from app.services.audit import record_audit_event
from app.services.settings_service import get_setting
from app.services.websocket_manager import ws_manager
from app.tools.manager import ToolManager
from app.tools.zap_tool import ZapTool

SCAN_PROFILES: Dict[str, Dict[str, Any]] = {
    "safe_discovery": {
        "label": "Safe Discovery",
        "description": "Nmap TCP connect discovery and light service identification on the approved ports (no vuln/exploit scripts).",
        "tools": ["nmap"],
        "requires_confirmation": False,
    },
    "web_baseline": {
        "label": "Web Baseline",
        "description": "HTTP security header, cookie, CORS and HTTPS-redirect analysis plus an OWASP ZAP passive baseline.",
        "tools": ["http_inspector", "owasp_zap"],
        "requires_confirmation": False,
    },
    "comprehensive": {
        "label": "Comprehensive Assessment",
        "description": "Safe Discovery and Web Baseline together. Requires explicit user confirmation.",
        "tools": ["nmap", "http_inspector", "owasp_zap"],
        "requires_confirmation": True,
    },
}

_LOG_FLUSH_SECONDS = 1.0
_LOG_MAX_CHARS = 15000


class ExternalScanConflictError(RuntimeError):
    """Raised when an external scan is already running."""


@dataclass
class ResolvedTarget:
    host: str
    url: str
    target_type: str
    port_spec: Optional[str] = None
    scope: Dict[str, List[Any]] = field(default_factory=dict)


def _load(raw: Optional[str]) -> List[Any]:
    try:
        value = json.loads(raw or "[]")
    except (TypeError, ValueError):
        return []
    return value if isinstance(value, list) else []


def scope_of(target: ExternalTarget) -> Dict[str, List[Any]]:
    sc = target.scope
    keys = ("approved_hostnames", "approved_ips", "approved_ports", "approved_paths", "excluded_hostnames", "excluded_ips", "excluded_paths")
    return {k: (_load(getattr(sc, f"{k}_json")) if sc else []) for k in keys}


def port_spec_from_scope(scope: Dict[str, List[Any]]) -> Optional[str]:
    """Approved ports as an nmap -p spec, or None when the scope does not restrict ports."""
    ports = sorted({int(p) for p in scope.get("approved_ports", []) if str(p).isdigit() and 1 <= int(p) <= 65535})
    return ",".join(str(p) for p in ports) or None


class _RunLog:
    """Collects log lines, persists them to the run at most once per second and
    broadcasts each line on the global WebSocket channel."""

    def __init__(self, db: Session, run: ExternalScanRun) -> None:
        self.db = db
        self.run = run
        self.lines: List[str] = []
        self._last_flush = 0.0

    def __call__(self, line: str, *, tool: Optional[str] = None) -> None:
        stamp = datetime.now(timezone.utc).strftime("%H:%M:%S")
        text = redact_text(f"[{stamp}]{f' [{tool}]' if tool else ''} {line}")
        self.lines.append(text)
        ws_manager.emit_from_thread(
            {"type": "external_scan_log", "external_scan_id": self.run.id, "tool_name": tool, "line": text}
        )
        if time.monotonic() - self._last_flush >= _LOG_FLUSH_SECONDS:
            self.flush()

    def flush(self) -> None:
        self.run.log_output = "\n".join(self.lines)[-_LOG_MAX_CHARS:]
        self.db.commit()
        self._last_flush = time.monotonic()


class ExternalScannerService:
    """Executes one authorized external scan at a time using predefined safe tool wrappers."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._active_run_id: Optional[int] = None
        self._cancel_event = threading.Event()

    @property
    def active_run_id(self) -> Optional[int]:
        return self._active_run_id

    def request_stop(self, scan_id: int) -> bool:
        if self._active_run_id == scan_id:
            self._cancel_event.set()
            return True
        return False

    # -- validation ---------------------------------------------------------------

    @staticmethod
    def _validate_target_and_scope(target: ExternalTarget, profile: str, active_confirmed: bool) -> ResolvedTarget:
        if profile not in SCAN_PROFILES:
            raise ExternalTargetValidationError(f"Unsupported scan profile: '{profile}'.")

        if SCAN_PROFILES[profile]["requires_confirmation"] and not active_confirmed:
            raise ExternalTargetValidationError(
                f"Profile '{SCAN_PROFILES[profile]['label']}' requires explicit user confirmation."
            )

        if not target.authorization or target.authorization.authorization_status != "approved":
            raise ExternalTargetValidationError("Target authorization is not 'approved'. Scanning is blocked.")

        scope = scope_of(target)
        ports = port_spec_from_scope(scope)

        if target.target_type == "url":
            parsed = urlparse(target.normalized_target)
            host = parsed.hostname or ""
            in_scope, reason = is_asset_in_scope(hostname=host, path=parsed.path or "/", scope=scope)
            if not in_scope:
                raise ExternalTargetValidationError(f"Scope check failed: {reason}")
            resolve_and_validate_dns(host)
            return ResolvedTarget(host=host, url=target.normalized_target, target_type="url", port_spec=ports, scope=scope)
        if target.target_type == "domain":
            host = target.normalized_target
            in_scope, reason = is_asset_in_scope(hostname=host, scope=scope)
            if not in_scope:
                raise ExternalTargetValidationError(f"Scope check failed: {reason}")
            resolve_and_validate_dns(host)
            return ResolvedTarget(host=host, url=f"https://{host}/", target_type="domain", port_spec=ports, scope=scope)

        ip = target.normalized_target
        in_scope, reason = is_asset_in_scope(ip=ip, scope=scope)
        if not in_scope:
            raise ExternalTargetValidationError(f"Scope check failed: {reason}")
        return ResolvedTarget(host=ip, url=f"http://{ip}/", target_type="ip", port_spec=ports, scope=scope)

    # -- lifecycle ----------------------------------------------------------------

    def start_scan(self, db: Session, *, target: ExternalTarget, profile: str, active_confirmed: bool) -> ExternalScanRun:
        with self._lock:
            if self._active_run_id is not None:
                raise ExternalScanConflictError(f"External scan #{self._active_run_id} is already running.")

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
                details={
                    "scan_id": run.id,
                    "profile": profile,
                    "tools": tools,
                    "active_confirmed": active_confirmed,
                    "port_scope": resolved.port_spec,
                },
            )

            self._active_run_id = run.id
            self._cancel_event.clear()
            threading.Thread(
                target=self._worker,
                args=(run.id, resolved, active_confirmed),
                daemon=True,
                name=f"cyberagent-ext-scan-{run.id}",
            ).start()
            return run

    def _emit_status(self, run: ExternalScanRun) -> None:
        ws_manager.emit_from_thread(
            {
                "type": "external_scan_status",
                "external_scan_id": run.id,
                "target_id": run.target_id,
                "status": run.status,
                "stage": run.current_stage,
                "active_tool": run.active_tool,
                "findings_count": run.findings_count,
            }
        )

    def _ai_triage(self, db: Session, run: ExternalScanRun, target: ExternalTarget, log: "_RunLog") -> None:
        """Optional local AI triage of the run's top findings plus an executive summary.

        Mirrors the local scan pipeline: skipped (with a logged reason) when no model is
        configured or Ollama is unreachable; never fails the run.
        """
        run.current_stage = "ai_triage"
        run.active_tool = "ollama"
        db.commit()
        self._emit_status(run)

        client = OllamaClient(
            base_url=get_setting(db, "ollama_base_url", settings.ollama_base_url),
            model=get_setting(db, "ollama_default_model", settings.ollama_default_model),
        )
        rows = ext_findings.order_by_priority(db.query(ExternalFinding).filter(ExternalFinding.scan_id == run.id)).all()
        counts: Dict[str, int] = {}
        for r in rows:
            counts[r.severity] = counts.get(r.severity, 0) + 1

        status = client.check_status() if client.model else {"connected": False, "error": "no model selected in Settings"}
        if not (status.get("connected") and status.get("model_available")):
            reason = status.get("error") or "model unavailable"
            log(f"AI triage skipped: {reason}.", tool="ollama")
            run.summary_text = f"External scan recorded {len(rows)} finding(s). AI triage skipped ({reason})."
            db.commit()
            return

        analyzer = FindingAnalyzer(client)
        limit = settings.external_ai_triage_limit
        log(f"Running local AI triage with {client.model} on the top {min(limit, len(rows))} finding(s).", tool="ollama")
        triaged = 0
        for row in rows[:limit]:
            if self._cancel_event.is_set():
                log("Stop requested; AI triage interrupted.", tool="ollama")
                break
            result = ext_findings.triage(analyzer, row)
            db.commit()
            if result.get("analyzed_by_ai"):
                triaged += 1
            else:
                log(f"AI triage failed for '{row.title}': {result.get('error', 'unknown error')}", tool="ollama")
        run.summary_text = analyzer.generate_executive_summary(
            project_name=target.name,
            target=target.normalized_target,
            severity_counts=counts,
            top_findings=[
                {
                    "severity": r.severity,
                    "title": r.title,
                    "detection_tool": r.source_tool,
                    "affected_location": r.affected_asset,
                }
                for r in rows[:10]
            ],
        )
        db.commit()
        log(f"AI triage finished: {triaged} finding(s) analysed.", tool="ollama")

    def _worker(self, run_id: int, resolved: ResolvedTarget, active_confirmed: bool) -> None:
        t0 = time.monotonic()
        db = SessionLocal()
        try:
            run = db.get(ExternalScanRun, run_id)
            target = db.get(ExternalTarget, run.target_id) if run else None
            if not run or not target:
                return

            log = _RunLog(db, run)
            run.status = "running"
            run.started_at = datetime.now(timezone.utc)
            run.current_stage = "executing"
            db.commit()
            self._emit_status(run)
            log(
                f"Authorized scan of {resolved.host} ({resolved.target_type}); "
                f"port scope: {resolved.port_spec or 'profile default'}."
            )

            # Least privilege: only the authorized host passes the tool policy.
            policy = SecurityPolicyManager(allow_external_targets=False, allowed_hosts=[resolved.host])
            tm = ToolManager(policy)
            tools: List[str] = json.loads(run.selected_tools_json or "[]")
            seen_fps: set[str] = set()
            saved = ok = failed = skipped = 0

            for tool_name in tools:
                if self._cancel_event.is_set():
                    log("Stop requested; remaining tools skipped.", tool=tool_name)
                    break

                tool = tm.get_tool(tool_name)
                info = tm.detect(tool_name)
                if not tool or not info or not info.installed:
                    log(f"Skipped: not installed ({info.status if info else 'unknown'}). {info.install_method if info else ''}".strip(), tool=tool_name)
                    skipped += 1
                    continue
                if isinstance(tool, ZapTool) and not tool.daemon_available():
                    log(f"Skipped: ZAP is installed but its daemon API is not running at {tool.api_url}.", tool=tool_name)
                    skipped += 1
                    continue

                # DNS can change between validation and execution (rebinding); re-check per tool.
                if resolved.target_type in ("url", "domain"):
                    try:
                        resolve_and_validate_dns(resolved.host)
                    except ExternalTargetValidationError as exc:
                        raise ExternalTargetValidationError(f"DNS re-validation failed before {tool_name}: {exc}") from exc

                run.active_tool = tool_name
                run.current_stage = f"running_{tool_name}"
                db.commit()
                self._emit_status(run)

                kwargs: Dict[str, Any] = {}
                if tool_name == "nmap":
                    tool_target = resolved.host
                    if resolved.port_spec:
                        kwargs["ports"] = resolved.port_spec
                else:
                    tool_target = resolved.url
                intensity = "passive" if (tool_name == "owasp_zap" and not active_confirmed) else "standard"
                timeout = int(settings.external_tool_timeouts.get(tool_name, settings.default_tool_timeout_seconds))
                log(f"Starting (intensity={intensity}, timeout={timeout}s).", tool=tool_name)

                with cancellation_scope(self._cancel_event):
                    res = tool.run(
                        target=tool_target,
                        intensity=intensity,
                        timeout_seconds=timeout,
                        active_approved=True if tool_name == "nmap" else active_confirmed,
                        log_cb=lambda line, _t=tool_name: log(line, tool=_t),
                        **kwargs,
                    )

                if self._cancel_event.is_set() and not res.success:
                    log("Stopped by user request.", tool=tool_name)
                    break
                if not res.success:
                    failed += 1
                    log(f"Failed after {res.duration_seconds:.1f}s: {redact_text(res.error_message or 'unknown error')}", tool=tool_name)
                    continue

                ok += 1
                new_here = 0
                fps_here = [nf.compute_fingerprint() for nf in res.findings]
                # A triage decision (false positive, accepted risk, ...) carries over to later runs.
                carried = ext_findings.sticky_statuses(db, target.id, fps_here)
                prior = ext_findings.prior_run_counts(db, target.id, fps_here, before_run_id=run.id)
                for nf, fp in zip(res.findings, fps_here):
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
                            status=carried.get(fp, "open"),
                            priority_score=ext_findings.compute_priority(
                                nf.severity, nf.confidence, nf.cwe_id, prior.get(fp, 0) + 1
                            ),
                        )
                    )
                    new_here += 1
                saved += new_here
                run.findings_count = saved
                db.commit()
                log(f"Completed in {res.duration_seconds:.1f}s with {new_here} finding(s).", tool=tool_name)

            run.findings_count = saved
            if saved and not self._cancel_event.is_set():
                self._ai_triage(db, run, target, log)
            run.active_tool = None
            run.completed_at = datetime.now(timezone.utc)
            run.duration_seconds = round(time.monotonic() - t0, 2)
            if self._cancel_event.is_set():
                run.status = "cancelled"
            elif ok == 0 and failed == 0:
                run.status = "failed"
                run.error_message = "No tool in this profile could run. Install the missing tools or start the ZAP daemon."
            elif failed and ok:
                run.status = "partial"
            elif failed:
                run.status = "failed"
            else:
                run.status = "completed"
            run.current_stage = run.status
            log(f"Finished: {run.status} · {ok} ran · {failed} failed · {skipped} skipped · {saved} finding(s).")
            log.flush()
            record_audit_event(
                db,
                event_type="external_scan_finished",
                target=target.normalized_target,
                status=run.status,
                actor="agent",
                details={"scan_id": run.id, "findings": saved, "ok": ok, "failed": failed, "skipped": skipped},
            )
            self._emit_status(run)
        except Exception as exc:
            logger.exception("External scan #%s failed", run_id)
            try:
                db.rollback()
                run = db.get(ExternalScanRun, run_id)
                if run:
                    run.status = "failed"
                    run.current_stage = "failed"
                    run.active_tool = None
                    run.error_message = redact_text(str(exc))
                    run.completed_at = datetime.now(timezone.utc)
                    run.duration_seconds = round(time.monotonic() - t0, 2)
                    db.commit()
                    self._emit_status(run)
            except Exception:
                logger.exception("Could not record failure of external scan #%s", run_id)
        finally:
            db.close()
            with self._lock:
                self._active_run_id = None
                self._cancel_event.clear()


external_scanner = ExternalScannerService()
