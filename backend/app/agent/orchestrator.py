"""Agent Orchestrator managing sequential scans, normalization, deduplication, AI triage, and live WS updates."""
from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.agent.finding_analyzer import FindingAnalyzer, VulnerabilityPrioritizer
from app.agent.ollama_client import OllamaClient
from app.agent.planner import SecurityPlanner
from app.core.cancellation import cancellation_scope
from app.core.config import settings
from app.core.logging_utils import logger
from app.database.session import SessionLocal
from app.models.entities import Finding, Project, Scan, ScanTask, Target
from app.security.policy import SecurityPolicyError, SecurityPolicyManager
from app.security.redactor import redact_text
from app.services.audit import record_audit_event
from app.services.settings_service import get_setting
from app.services.websocket_manager import ws_manager
from app.tools.base import NormalizedFinding
from app.tools.manager import ToolManager


class ScanAlreadyRunningError(RuntimeError):
    """Raised when a user starts a scan while another resource-intensive scan is active."""


class AgentOrchestrator:
    """Executes one local security assessment at a time with full auditability."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._active_scan_id: Optional[int] = None
        # Set by request_cancel; bound into each tool run so subprocesses are killed promptly.
        self._cancel_event = threading.Event()

    @property
    def _cancel_requested(self) -> bool:
        return self._cancel_event.is_set()

    def is_running(self) -> bool:
        return self._active_scan_id is not None

    def get_active_scan_id(self) -> Optional[int]:
        return self._active_scan_id

    def request_cancel(self, scan_id: int) -> bool:
        if self._active_scan_id == scan_id:
            self._cancel_event.set()
            return True
        return False

    def start_scan_async(
        self,
        db: Session,
        *,
        project: Project,
        target: Optional[Target],
        categories: List[str],
        requested_tools: List[str],
        intensity: str,
        active_scan_approved: bool,
        run_ai_analysis: bool = True,
    ) -> Scan:
        """Validate target/policy, persist scan + tasks, and start background worker thread."""
        with self._lock:
            if self._active_scan_id is not None:
                raise ScanAlreadyRunningError(
                    f"Scan #{self._active_scan_id} is currently running. Wait for it to finish to protect local RAM/VRAM."
                )

            allow_ext = get_setting(db, "allow_external_targets", "false") == "true"
            require_approval = get_setting(db, "require_approval_for_active_scans", "true") == "true"
            policy = SecurityPolicyManager(allow_external_targets=allow_ext)
            tool_manager = ToolManager(policy)
            planner = SecurityPlanner(tool_manager, policy)

            target_type = target.target_type if target else ("source_dir" if project.source_path else "local_host")
            target_value = target.value if target else (project.source_path or "127.0.0.1")

            # Strict policy check on target
            if target_type == "web_app":
                target_value = policy.validate_target_url(target_value)
            elif target_type == "local_host":
                target_value = policy.validate_target_host(target_value)
            elif target_type == "source_dir":
                target_value = str(policy.validate_workspace_path(target_value, must_exist=True))

            if project.source_path:
                policy.validate_workspace_path(project.source_path, must_exist=True)

            plan = planner.build_plan(
                categories=categories,
                requested_tools=requested_tools,
                intensity=intensity,
                source_path=project.source_path,
                target_type=target_type,
                target_value=target_value,
                active_scan_approved=active_scan_approved,
            )

            # Enforce active scan approval if required
            if require_approval and plan.get("requires_active_approval") and not active_scan_approved:
                raise SecurityPolicyError(
                    "Active scanning requires explicit user approval before execution."
                )

            # Persist project detected tech stack
            project.tech_stack_json = json.dumps(plan.get("tech_stack", {}), ensure_ascii=False)

            scan = Scan(
                project_id=project.id,
                target_id=target.id if target else None,
                target_display=target_value,
                scan_categories_json=json.dumps(categories),
                selected_tools_json=json.dumps([s["tool_name"] for s in plan["steps"]]),
                intensity=intensity,
                status="pending",
                current_stage="initializing",
                active_scan_approved=active_scan_approved,
                agent_plan_json=json.dumps(plan, ensure_ascii=False),
            )
            db.add(scan)
            db.commit()
            db.refresh(scan)

            for step in plan["steps"]:
                task = ScanTask(
                    scan_id=scan.id,
                    tool_name=step["tool_name"],
                    stage_name=f"{step['display_name']} ({step['category']})",
                    status="pending" if step["available"] else "skipped",
                    error_message=None if step["available"] else f"{step['display_name']} is not installed.",
                )
                db.add(task)
            db.commit()
            db.refresh(scan)

            record_audit_event(
                db,
                event_type="scan_started",
                target=target_value,
                status="info",
                details={
                    "scan_id": scan.id,
                    "project": project.name,
                    "tools": [s["tool_name"] for s in plan["steps"]],
                    "intensity": intensity,
                    "active_approved": active_scan_approved,
                },
            )

            self._active_scan_id = scan.id
            self._cancel_event.clear()

            thread = threading.Thread(
                target=self._run_scan_worker,
                args=(scan.id, allow_ext, run_ai_analysis),
                daemon=True,
                name=f"cyberagent-scan-{scan.id}",
            )
            thread.start()
            return scan

    def _emit(self, scan_id: int, event_type: str, **payload: Any) -> None:
        ws_manager.emit_from_thread(
            {
                "type": event_type,
                "scan_id": scan_id,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                **payload,
            },
            scan_id=scan_id,
        )

    def _persist_findings(
        self,
        db: Session,
        *,
        project_id: int,
        scan_id: int,
        findings: List[NormalizedFinding],
    ) -> List[Finding]:
        """Persist one tool's findings in a single transaction.

        Duplicates inside this scan bump occurrence_count on the existing row; the
        occurrence count across earlier scans of the project is read with one grouped
        query instead of two queries per finding.
        """
        if not findings:
            return []
        fps = [nf.compute_fingerprint() for nf in findings]
        prior_counts = dict(
            db.query(Finding.fingerprint, func.max(Finding.occurrence_count))
            .filter(Finding.project_id == project_id, Finding.fingerprint.in_(set(fps)), Finding.scan_id != scan_id)
            .group_by(Finding.fingerprint)
            .all()
        )
        in_scan: Dict[str, Finding] = {
            f.fingerprint: f
            for f in db.query(Finding).filter(Finding.scan_id == scan_id, Finding.fingerprint.in_(set(fps))).all()
        }

        created: List[Finding] = []
        for fp, nf in zip(fps, findings):
            existing = in_scan.get(fp)
            if existing is not None:
                existing.occurrence_count += 1
                continue
            occurrence = int(prior_counts.get(fp) or 0) + 1
            priority = VulnerabilityPrioritizer.compute_priority_score(
                severity=nf.severity,
                confidence=nf.confidence,
                cvss_score=nf.cvss_score,
                cwe_id=nf.cwe_id,
                occurrence_count=occurrence,
            )
            finding = Finding(
                project_id=project_id,
                scan_id=scan_id,
                fingerprint=fp,
                title=redact_text(nf.title)[:300],
                severity=nf.severity,
                cvss_score=nf.cvss_score,
                confidence=nf.confidence,
                cwe_id=nf.cwe_id,
                owasp_category=nf.owasp_category,
                affected_location=redact_text(nf.affected_location)[:500],
                line_number=nf.line_number,
                evidence=redact_text(nf.evidence),
                detection_tool=nf.detection_tool,
                rule_id=nf.rule_id,
                technical_explanation=redact_text(nf.technical_explanation),
                potential_impact=redact_text(nf.potential_impact),
                recommended_remediation=redact_text(nf.recommended_remediation),
                is_ai_hypothesis=nf.is_ai_hypothesis,
                priority_score=priority,
                status="open",
                verification_status="unverified",
                occurrence_count=occurrence,
            )
            db.add(finding)
            in_scan[fp] = finding
            created.append(finding)
        db.commit()
        return created

    def _run_scan_worker(self, scan_id: int, allow_external: bool, run_ai_analysis: bool) -> None:
        started_monotonic = time.monotonic()
        db = SessionLocal()
        try:
            scan = db.get(Scan, scan_id)
            if not scan:
                return
            project = db.get(Project, scan.project_id)
            if not project:
                return

            policy = SecurityPolicyManager(allow_external_targets=allow_external)
            tool_manager = ToolManager(policy)
            timeout_sec = int(get_setting(db, "default_tool_timeout_seconds", "180"))
            ollama_url = get_setting(db, "ollama_base_url", settings.ollama_base_url)
            ollama_model = get_setting(db, "ollama_default_model", "")
            ollama_client = OllamaClient(base_url=ollama_url, model=ollama_model)
            analyzer = FindingAnalyzer(ollama_client)

            scan.status = "running"
            scan.started_at = datetime.now(timezone.utc)
            scan.current_stage = "executing_tools"
            db.commit()

            self._emit(scan_id, "scan_status", status="running", stage="executing_tools", active_tool=None)

            plan = json.loads(scan.agent_plan_json or "{}")
            step_targets = {s["tool_name"]: s["target"] for s in plan.get("steps", [])}

            tasks = db.query(ScanTask).filter(ScanTask.scan_id == scan_id).order_by(ScanTask.id).all()
            completed_ok = 0
            failed_count = 0
            total_findings = 0

            for task in tasks:
                if self._cancel_requested:
                    task.status = "skipped"
                    task.error_message = "Scan cancelled by user."
                    db.commit()
                    continue

                if task.status == "skipped":
                    self._emit(
                        scan_id,
                        "task_update",
                        task_id=task.id,
                        tool_name=task.tool_name,
                        status="skipped",
                        message=task.error_message or "Skipped",
                    )
                    continue

                tool = tool_manager.get_tool(task.tool_name)
                if not tool:
                    task.status = "failed"
                    task.error_message = f"Tool '{task.tool_name}' not found."
                    failed_count += 1
                    db.commit()
                    continue

                scan.active_tool = tool.name
                scan.current_stage = f"running_{tool.name}"
                task.status = "running"
                task.started_at = datetime.now(timezone.utc)
                db.commit()

                self._emit(
                    scan_id,
                    "task_update",
                    task_id=task.id,
                    tool_name=tool.name,
                    status="running",
                    stage=scan.current_stage,
                    message=f"Starting {tool.display_name}...",
                )

                target_for_tool = step_targets.get(tool.name, scan.target_display)
                live_lines: List[str] = []

                def on_log(line: str, _tid: int = task.id, _tname: str = tool.name) -> None:
                    live_lines.append(line)
                    self._emit(scan_id, "log", task_id=_tid, tool_name=_tname, line=line)

                with cancellation_scope(self._cancel_event):
                    result = tool.run(
                        target=target_for_tool,
                        intensity=scan.intensity,
                        timeout_seconds=timeout_sec,
                        active_approved=scan.active_scan_approved,
                        log_cb=on_log,
                    )

                task.command_summary = result.command_summary
                task.log_output = redact_text(result.log_output or "\n".join(live_lines))[:15000]
                task.duration_seconds = round(result.duration_seconds, 2)
                task.completed_at = datetime.now(timezone.utc)

                if result.success:
                    saved = self._persist_findings(db, project_id=project.id, scan_id=scan_id, findings=result.findings)
                    saved_count = len(saved)
                    for finding in saved:
                        self._emit(
                            scan_id,
                            "finding_discovered",
                            finding={
                                "id": finding.id,
                                "title": finding.title,
                                "severity": finding.severity,
                                "detection_tool": finding.detection_tool,
                                "affected_location": finding.affected_location,
                            },
                        )
                    task.status = "completed"
                    task.findings_found = saved_count
                    completed_ok += 1
                    total_findings += saved_count
                elif self._cancel_requested:
                    task.status = "skipped"
                    task.error_message = "Stopped by user request."
                else:
                    task.status = "failed"
                    task.error_message = redact_text(result.error_message or "Tool execution failed.")
                    failed_count += 1

                db.commit()
                self._emit(
                    scan_id,
                    "task_update",
                    task_id=task.id,
                    tool_name=tool.name,
                    status=task.status,
                    findings_found=task.findings_found,
                    duration_seconds=task.duration_seconds,
                    message=task.error_message or f"Completed with {task.findings_found} finding(s).",
                )

            # Update actual unique findings count stored for this scan
            scan_findings = db.query(Finding).filter(Finding.scan_id == scan_id).order_by(Finding.priority_score.desc()).all()
            scan.findings_count = len(scan_findings)

            # Stage: Optional local AI triage (limited to top 5 findings to respect 8GB VRAM / speed)
            if run_ai_analysis and scan_findings and not self._cancel_requested:
                scan.current_stage = "ai_analysis"
                scan.active_tool = "ollama"
                db.commit()
                self._emit(scan_id, "scan_status", status="running", stage="ai_analysis", active_tool="ollama")
                self._emit(scan_id, "log", tool_name="ollama", line=f"Running local AI triage with {ollama_model}...")

                status_info = ollama_client.check_status()
                if status_info.get("connected") and status_info.get("model_available"):
                    for f in scan_findings[:5]:
                        if self._cancel_requested:
                            break
                        insight = analyzer.analyze_finding(
                            {
                                "title": f.title,
                                "detection_tool": f.detection_tool,
                                "severity": f.severity,
                                "cwe_id": f.cwe_id,
                                "affected_location": f.affected_location,
                                "evidence": f.evidence,
                                "technical_explanation": f.technical_explanation,
                            }
                        )
                        f.ai_analysis_json = json.dumps(insight, ensure_ascii=False)
                        db.commit()
                    sev_counts: Dict[str, int] = {}
                    for f in scan_findings:
                        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
                    scan.summary_text = analyzer.generate_executive_summary(
                        project_name=project.name,
                        target=scan.target_display,
                        severity_counts=sev_counts,
                        top_findings=[
                            {
                                "severity": f.severity,
                                "title": f.title,
                                "detection_tool": f.detection_tool,
                                "affected_location": f.affected_location,
                            }
                            for f in scan_findings[:10]
                        ],
                    )
                else:
                    self._emit(
                        scan_id,
                        "log",
                        tool_name="ollama",
                        line=f"Ollama triage skipped: {status_info.get('error')}",
                    )
                    scan.summary_text = (
                        f"Scan completed with {len(scan_findings)} finding(s). "
                        f"AI triage skipped ({status_info.get('error')})."
                    )
            else:
                scan.summary_text = f"Scan finished with {len(scan_findings)} finding(s)."

            if self._cancel_requested:
                scan.status = "cancelled"
            elif failed_count > 0 and completed_ok == 0:
                scan.status = "failed"
            elif failed_count > 0:
                scan.status = "partial"
            else:
                scan.status = "completed"

            scan.current_stage = scan.status
            scan.active_tool = None
            scan.completed_at = datetime.now(timezone.utc)
            scan.duration_seconds = round(time.monotonic() - started_monotonic, 2)
            db.commit()

            record_audit_event(
                db,
                event_type="scan_finished",
                target=scan.target_display,
                status=scan.status,
                actor="agent",
                details={
                    "scan_id": scan.id,
                    "findings_count": scan.findings_count,
                    "duration_seconds": scan.duration_seconds,
                    "completed_tasks": completed_ok,
                    "failed_tasks": failed_count,
                },
            )

            self._emit(
                scan_id,
                "scan_status",
                status=scan.status,
                stage=scan.current_stage,
                active_tool=None,
                findings_count=scan.findings_count,
                duration_seconds=scan.duration_seconds,
            )
        except Exception as exc:
            logger.exception("Unhandled error in scan worker #%s", scan_id)
            try:
                scan = db.get(Scan, scan_id)
                if scan:
                    scan.status = "failed"
                    scan.current_stage = "failed"
                    scan.active_tool = None
                    scan.error_message = redact_text(str(exc))
                    scan.completed_at = datetime.now(timezone.utc)
                    scan.duration_seconds = round(time.monotonic() - started_monotonic, 2)
                    db.commit()
                    self._emit(scan_id, "scan_status", status="failed", stage="failed", error=scan.error_message)
            except Exception:
                pass
        finally:
            db.close()
            with self._lock:
                self._active_scan_id = None
                self._cancel_event.clear()


orchestrator = AgentOrchestrator()
