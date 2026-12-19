"""AI-Assisted Remediation Engine with mandatory approval, unified diff, and backups."""
from __future__ import annotations

import difflib
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.agent.ollama_client import OllamaClient, OllamaError
from app.core.config import settings
from app.models.entities import Finding, Project, RemediationProposal
from app.security.policy import SecurityPolicyError, SecurityPolicyManager
from app.security.redactor import redact_text
from app.services.audit import record_audit_event


class RemediationSuggestionSchema(BaseModel):
    """Strict schema validated on LLM remediation proposals."""

    explanation: str = Field(..., min_length=10, max_length=3000)
    fixed_code: str = Field(..., min_length=1)


class RemediationEngine:
    """Generates, reviews, backs up, applies, and rolls back source code fixes safely."""

    def __init__(
        self,
        ollama: Optional[OllamaClient] = None,
        policy: Optional[SecurityPolicyManager] = None,
    ) -> None:
        self.ollama = ollama or OllamaClient()
        self.policy = policy or SecurityPolicyManager()

    def _resolve_finding_file(self, project: Project, finding: Finding) -> Path:
        if not project.source_path:
            raise SecurityPolicyError(
                "This project does not have a local source code directory configured for remediation."
            )
        if not finding.affected_location:
            raise SecurityPolicyError("Finding does not specify an affected file path.")
        if finding.affected_location.startswith(("http://", "https://")):
            raise SecurityPolicyError(
                "This finding affects a live HTTP endpoint rather than a local source file. "
                "Apply server/header hardening manually in the application source code."
            )
        target_file = self.policy.validate_file_in_base(
            Path(project.source_path), finding.affected_location
        )
        if not target_file.is_file():
            raise SecurityPolicyError(f"Affected file not found in workspace: '{finding.affected_location}'.")
        if target_file.stat().st_size > settings.max_file_size_bytes:
            raise SecurityPolicyError("File exceeds maximum allowed size for automated remediation.")
        return target_file

    def generate_proposal(self, db: Session, finding: Finding) -> RemediationProposal:
        """Analyze affected local source file and propose a fix without modifying disk."""
        project = db.get(Project, finding.project_id)
        if not project:
            raise ValueError("Project not found.")

        file_path = self._resolve_finding_file(project, finding)
        original_code = file_path.read_text(encoding="utf-8", errors="replace")

        prompt = (
            "You are proposing a minimal, safe remediation patch for a security vulnerability.\n"
            "Return the FULL corrected file contents in 'fixed_code' and a clear rationale in 'explanation'.\n"
            "Do NOT remove unrelated functionality. Replace any hardcoded secrets with environment variable lookups (e.g., os.environ.get).\n\n"
            f"Finding Title: {finding.title}\n"
            f"Severity: {finding.severity}\n"
            f"CWE: {finding.cwe_id or 'N/A'}\n"
            f"Line Number: {finding.line_number or 'N/A'}\n"
            f"Explanation: {finding.technical_explanation}\n"
            f"File: {finding.affected_location}\n"
            "--- CURRENT FILE CONTENT ---\n"
            f"{redact_text(original_code)}\n"
            "--- END FILE CONTENT ---\n"
        )

        suggestion = self.ollama.generate_structured(
            prompt,
            RemediationSuggestionSchema,
            system_prompt=(
                "You are a senior secure software engineer. Produce clean, minimal, syntactically valid "
                "fixes that resolve the security issue. Never leave hardcoded secrets in code."
            ),
            temperature=0.1,
        )

        proposed_code = suggestion.fixed_code
        if not proposed_code.endswith("\n") and original_code.endswith("\n"):
            proposed_code += "\n"

        diff_lines = list(
            difflib.unified_diff(
                original_code.splitlines(keepends=True),
                proposed_code.splitlines(keepends=True),
                fromfile=f"a/{finding.affected_location}",
                tofile=f"b/{finding.affected_location}",
            )
        )
        unified_diff = "".join(diff_lines) if diff_lines else "(No textual changes proposed.)"

        proposal = RemediationProposal(
            finding_id=finding.id,
            file_path=str(file_path),
            original_code=redact_text(original_code),
            proposed_code=proposed_code,
            unified_diff=redact_text(unified_diff),
            explanation=suggestion.explanation,
            model_used=self.ollama.model,
            status="proposed",
        )
        db.add(proposal)
        db.commit()
        db.refresh(proposal)

        record_audit_event(
            db,
            event_type="remediation_proposed",
            target=finding.affected_location,
            status="info",
            actor="agent",
            details={"finding_id": finding.id, "proposal_id": proposal.id, "model": self.ollama.model},
        )
        return proposal

    def decide_and_apply(
        self,
        db: Session,
        proposal: RemediationProposal,
        *,
        approved: bool,
        reason: str = "",
    ) -> RemediationProposal:
        """Apply a remediation proposal ONLY after explicit approval and backup creation."""
        finding = db.get(Finding, proposal.finding_id)
        if not finding:
            raise ValueError("Associated finding not found.")
        project = db.get(Project, finding.project_id)
        if not project or not project.source_path:
            raise SecurityPolicyError("Project source directory missing.")

        if not approved:
            proposal.status = "rejected"
            db.commit()
            db.refresh(proposal)
            record_audit_event(
                db,
                event_type="remediation_rejected",
                target=finding.affected_location,
                status="info",
                details={"proposal_id": proposal.id, "reason": reason},
            )
            return proposal

        # Enforce workspace safety again before writing
        target_file = self.policy.validate_file_in_base(Path(project.source_path), finding.affected_location)
        if not target_file.is_file():
            raise SecurityPolicyError("Target file no longer exists in workspace.")

        # Mandatory backup before modification
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        backup_dir = (settings.backups_dir / f"project_{project.id}" / f"proposal_{proposal.id}_{timestamp}").resolve()
        backup_dir.mkdir(parents=True, exist_ok=True)
        backup_file = backup_dir / target_file.name
        shutil.copy2(target_file, backup_file)

        try:
            target_file.write_text(proposal.proposed_code, encoding="utf-8")
            now = datetime.now(timezone.utc)
            proposal.backup_path = str(backup_file)
            proposal.approved_at = now
            proposal.applied_at = now
            proposal.status = "applied"
            finding.status = "in_remediation"
            finding.verification_status = "unverified"
            db.commit()
            db.refresh(proposal)

            record_audit_event(
                db,
                event_type="remediation_applied",
                target=finding.affected_location,
                status="success",
                details={"proposal_id": proposal.id, "backup_path": str(backup_file)},
            )
            return proposal
        except Exception as exc:
            proposal.status = "failed"
            db.commit()
            record_audit_event(
                db,
                event_type="remediation_failed",
                target=finding.affected_location,
                status="error",
                details={"proposal_id": proposal.id, "error": str(exc)},
            )
            raise

    def rollback(self, db: Session, proposal: RemediationProposal) -> RemediationProposal:
        """Restore the original file from its saved backup."""
        if not proposal.backup_path:
            raise SecurityPolicyError("No backup file recorded for this proposal.")
        backup_file = self.policy.validate_workspace_path(proposal.backup_path, must_exist=True)
        target_file = self.policy.validate_workspace_path(proposal.file_path)
        shutil.copy2(backup_file, target_file)
        proposal.status = "rolled_back"
        finding = db.get(Finding, proposal.finding_id)
        if finding:
            finding.status = "open"
            finding.verification_status = "unverified"
        db.commit()
        db.refresh(proposal)
        record_audit_event(
            db,
            event_type="remediation_rolled_back",
            target=str(target_file),
            status="info",
            details={"proposal_id": proposal.id},
        )
        return proposal
