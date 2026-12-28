"""Verification Engine: re-runs the relevant security tool to verify remediated findings."""
from __future__ import annotations

from typing import Optional

from sqlalchemy.orm import Session

from app.models.entities import (
    Finding,
    Project,
    RemediationProposal,
    Scan,
    VerificationResult,
)
from app.security.policy import SecurityPolicyManager
from app.services.audit import record_audit_event
from app.tools.manager import ToolManager


class VerificationEngine:
    """Never marks a vulnerability fixed until a re-scan verifies it."""

    def __init__(
        self,
        tool_manager: Optional[ToolManager] = None,
        policy: Optional[SecurityPolicyManager] = None,
    ) -> None:
        self.policy = policy or SecurityPolicyManager()
        self.tool_manager = tool_manager or ToolManager(self.policy)

    def verify_finding(
        self,
        db: Session,
        finding: Finding,
        proposal: Optional[RemediationProposal] = None,
    ) -> VerificationResult:
        project = db.get(Project, finding.project_id)
        scan = db.get(Scan, finding.scan_id)
        if not project:
            raise ValueError("Project not found.")

        tool = self.tool_manager.get_tool(finding.detection_tool)
        if not tool:
            res = VerificationResult(
                finding_id=finding.id,
                proposal_id=proposal.id if proposal else None,
                tool_name=finding.detection_tool,
                status="error",
                evidence=f"Detection tool '{finding.detection_tool}' is no longer registered.",
            )
            db.add(res)
            db.commit()
            db.refresh(res)
            return res

        # Determine appropriate target
        if finding.detection_tool in ("http_inspector", "owasp_zap", "nmap"):
            target = finding.affected_location if finding.affected_location.startswith(("http://", "https://")) else (scan.target_display if scan else "")
        else:
            target = project.source_path or ""

        if not target:
            res = VerificationResult(
                finding_id=finding.id,
                proposal_id=proposal.id if proposal else None,
                tool_name=finding.detection_tool,
                status="error",
                evidence="Unable to determine target for verification scan.",
            )
            db.add(res)
            db.commit()
            db.refresh(res)
            return res

        exec_result = tool.run(
            target=target,
            intensity="passive",
            timeout_seconds=120,
            active_approved=False,
        )

        if not exec_result.success:
            finding.verification_status = "verification_failed"
            status = "error"
            evidence = f"Verification scan failed: {exec_result.error_message}"
        else:
            # Check if same rule_id + affected_location (or same fingerprint) still triggers
            still_found = False
            matched_ev = ""
            target_loc = finding.affected_location.replace("\\", "/").lower()
            for nf in exec_result.findings:
                nf_loc = nf.affected_location.replace("\\", "/").lower()
                if nf.compute_fingerprint() == finding.fingerprint:
                    still_found = True
                    matched_ev = nf.evidence
                    break
                if finding.rule_id and nf.rule_id == finding.rule_id and nf_loc == target_loc:
                    still_found = True
                    matched_ev = nf.evidence
                    break

            if still_found:
                status = "still_present"
                finding.verification_status = "verified_present"
                finding.status = "open"
                evidence = f"Re-scan with {tool.display_name} still detected this issue: {matched_ev[:400]}"
            else:
                status = "passed_fixed"
                finding.verification_status = "verified_fixed"
                finding.status = "fixed"
                evidence = f"Re-scan with {tool.display_name} completed cleanly and no longer detected '{finding.title}' at '{finding.affected_location}'."

        vr = VerificationResult(
            finding_id=finding.id,
            proposal_id=proposal.id if proposal else None,
            tool_name=finding.detection_tool,
            status=status,
            evidence=evidence,
        )
        db.add(vr)
        db.commit()
        db.refresh(vr)

        record_audit_event(
            db,
            event_type="finding_verification",
            target=finding.affected_location,
            status="success" if status == "passed_fixed" else "warning",
            details={"finding_id": finding.id, "tool": tool.name, "result": status},
        )
        return vr
