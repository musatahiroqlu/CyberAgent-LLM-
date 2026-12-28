"""SQLAlchemy ORM entities for CyberAgent."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import List, Optional

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.session import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Project(Base):
    __tablename__ = "projects"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False, unique=True)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    source_path: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    tech_stack_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )

    targets: Mapped[List["Target"]] = relationship(
        back_populates="project", cascade="all, delete-orphan"
    )
    scans: Mapped[List["Scan"]] = relationship(
        back_populates="project", cascade="all, delete-orphan"
    )
    findings: Mapped[List["Finding"]] = relationship(
        back_populates="project", cascade="all, delete-orphan"
    )


class Target(Base):
    __tablename__ = "targets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    target_type: Mapped[str] = mapped_column(String(40), nullable=False)  # web_app | source_dir | local_host
    value: Mapped[str] = mapped_column(String(500), nullable=False)  # URL, path, or host
    authorized: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    notes: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    project: Mapped["Project"] = relationship(back_populates="targets")
    scans: Mapped[List["Scan"]] = relationship(back_populates="target")


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    target_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("targets.id", ondelete="SET NULL"), nullable=True
    )
    target_display: Mapped[str] = mapped_column(String(500), nullable=False)
    scan_categories_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    selected_tools_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    intensity: Mapped[str] = mapped_column(String(32), default="standard", nullable=False)  # passive | standard | deep
    status: Mapped[str] = mapped_column(String(32), default="pending", nullable=False, index=True)
    # pending | running | completed | failed | cancelled | partial
    current_stage: Mapped[str] = mapped_column(String(120), default="queued", nullable=False)
    active_tool: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    active_scan_approved: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    agent_plan_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    summary_text: Mapped[str] = mapped_column(Text, default="", nullable=False)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    findings_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_seconds: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    project: Mapped["Project"] = relationship(back_populates="scans")
    target: Mapped[Optional["Target"]] = relationship(back_populates="scans")
    tasks: Mapped[List["ScanTask"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", order_by="ScanTask.id"
    )
    findings: Mapped[List["Finding"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )


class ScanTask(Base):
    __tablename__ = "scan_tasks"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    tool_name: Mapped[str] = mapped_column(String(64), nullable=False)
    stage_name: Mapped[str] = mapped_column(String(120), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="pending", nullable=False)
    # pending | running | completed | failed | skipped
    command_summary: Mapped[str] = mapped_column(Text, default="", nullable=False)
    findings_found: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    log_output: Mapped[str] = mapped_column(Text, default="", nullable=False)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_seconds: Mapped[Optional[float]] = mapped_column(Float, nullable=True)

    scan: Mapped["Scan"] = relationship(back_populates="tasks")


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    fingerprint: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    severity: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    # Critical | High | Medium | Low | Informational
    cvss_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    confidence: Mapped[str] = mapped_column(String(24), default="Medium", nullable=False)
    # High | Medium | Low
    cwe_id: Mapped[Optional[str]] = mapped_column(String(40), nullable=True)
    owasp_category: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    affected_location: Mapped[str] = mapped_column(String(500), default="", nullable=False)
    line_number: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    evidence: Mapped[str] = mapped_column(Text, default="", nullable=False)
    detection_tool: Mapped[str] = mapped_column(String(64), nullable=False)
    rule_id: Mapped[Optional[str]] = mapped_column(String(160), nullable=True)
    technical_explanation: Mapped[str] = mapped_column(Text, default="", nullable=False)
    potential_impact: Mapped[str] = mapped_column(Text, default="", nullable=False)
    recommended_remediation: Mapped[str] = mapped_column(Text, default="", nullable=False)
    ai_analysis_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    is_ai_hypothesis: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    priority_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="open", nullable=False, index=True)
    # open | confirmed | in_remediation | fixed | false_positive | accepted_risk
    verification_status: Mapped[str] = mapped_column(String(32), default="unverified", nullable=False)
    # unverified | verified_present | verified_fixed | verification_failed
    occurrence_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )

    project: Mapped["Project"] = relationship(back_populates="findings")
    scan: Mapped["Scan"] = relationship(back_populates="findings")
    remediation_proposals: Mapped[List["RemediationProposal"]] = relationship(
        back_populates="finding", cascade="all, delete-orphan"
    )
    verification_results: Mapped[List["VerificationResult"]] = relationship(
        back_populates="finding", cascade="all, delete-orphan"
    )


class RemediationProposal(Base):
    __tablename__ = "remediation_proposals"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    file_path: Mapped[str] = mapped_column(String(500), nullable=False)
    original_code: Mapped[str] = mapped_column(Text, default="", nullable=False)
    proposed_code: Mapped[str] = mapped_column(Text, default="", nullable=False)
    unified_diff: Mapped[str] = mapped_column(Text, default="", nullable=False)
    explanation: Mapped[str] = mapped_column(Text, default="", nullable=False)
    model_used: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="proposed", nullable=False)
    # proposed | approved | rejected | applied | failed | rolled_back
    backup_path: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    approved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    applied_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    finding: Mapped["Finding"] = relationship(back_populates="remediation_proposals")
    verification_results: Mapped[List["VerificationResult"]] = relationship(
        back_populates="proposal"
    )


class VerificationResult(Base):
    __tablename__ = "verification_results"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    proposal_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("remediation_proposals.id", ondelete="SET NULL"), nullable=True
    )
    tool_name: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)  # passed_fixed | still_present | error
    evidence: Mapped[str] = mapped_column(Text, default="", nullable=False)
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    finding: Mapped["Finding"] = relationship(back_populates="verification_results")
    proposal: Mapped[Optional["RemediationProposal"]] = relationship(back_populates="verification_results")


class ToolInventory(Base):
    __tablename__ = "tool_inventory"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    name: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    display_name: Mapped[str] = mapped_column(String(120), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    installed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    version: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    executable_path: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    status: Mapped[str] = mapped_column(String(40), default="unknown", nullable=False)
    # available | missing | error | requires_elevation
    install_method: Mapped[str] = mapped_column(Text, default="", nullable=False)
    last_checked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    notes: Mapped[str] = mapped_column(Text, default="", nullable=False)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    actor: Mapped[str] = mapped_column(String(64), default="user", nullable=False)
    target: Mapped[str] = mapped_column(String(300), default="", nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="info", nullable=False)
    details_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class AppSetting(Base):
    __tablename__ = "app_settings"

    key: Mapped[str] = mapped_column(String(120), primary_key=True)
    value: Mapped[str] = mapped_column(Text, default="", nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )


class ExternalTarget(Base):
    __tablename__ = "external_targets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    original_input: Mapped[str] = mapped_column(String(500), nullable=False)
    normalized_target: Mapped[str] = mapped_column(String(500), nullable=False, unique=True, index=True)
    target_type: Mapped[str] = mapped_column(String(24), nullable=False)  # domain | url | ip
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="active", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )

    authorization: Mapped[Optional["TargetAuthorization"]] = relationship(
        back_populates="target", uselist=False, cascade="all, delete-orphan"
    )
    scope: Mapped[Optional["TargetScope"]] = relationship(
        back_populates="target", uselist=False, cascade="all, delete-orphan"
    )


class TargetAuthorization(Base):
    __tablename__ = "target_authorizations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    target_id: Mapped[int] = mapped_column(
        ForeignKey("external_targets.id", ondelete="CASCADE"), nullable=False, unique=True, index=True
    )
    authorization_status: Mapped[str] = mapped_column(String(24), default="pending", nullable=False)
    # pending | approved | revoked
    confirmation_text_version: Mapped[str] = mapped_column(String(32), default="v1", nullable=False)
    confirmed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    authorization_notes: Mapped[str] = mapped_column(Text, default="", nullable=False)

    target: Mapped["ExternalTarget"] = relationship(back_populates="authorization")


class TargetScope(Base):
    __tablename__ = "target_scopes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    target_id: Mapped[int] = mapped_column(
        ForeignKey("external_targets.id", ondelete="CASCADE"), nullable=False, unique=True, index=True
    )
    approved_hostnames_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    approved_ips_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    approved_ports_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    approved_paths_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    excluded_hostnames_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    excluded_ips_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    excluded_paths_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )

    target: Mapped["ExternalTarget"] = relationship(back_populates="scope")


class PassiveReconRun(Base):
    __tablename__ = "passive_recon_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    target_id: Mapped[int] = mapped_column(
        ForeignKey("external_targets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    status: Mapped[str] = mapped_column(String(24), default="running", nullable=False)
    # running | completed | failed
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_seconds: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    dns_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    subdomains_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    tls_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    http_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    tech_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    public_web_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)


class FindingAIAnalysis(Base):
    __tablename__ = "finding_ai_analyses"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    finding_id: Mapped[int] = mapped_column(
        ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True
    )
    model_used: Mapped[str] = mapped_column(String(120), nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="completed", nullable=False)
    # completed | failed
    ai_severity: Mapped[Optional[str]] = mapped_column(String(24), nullable=True)
    priority_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    priority_category: Mapped[Optional[str]] = mapped_column(String(24), nullable=True)
    confidence_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    false_positive_status: Mapped[str] = mapped_column(String(32), default="Unreviewed", nullable=False)
    analysis_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class ExternalScanRun(Base):
    __tablename__ = "external_scan_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    target_id: Mapped[int] = mapped_column(
        ForeignKey("external_targets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    profile: Mapped[str] = mapped_column(String(40), nullable=False)
    # safe_discovery | web_baseline | comprehensive | local_source
    status: Mapped[str] = mapped_column(String(24), default="pending", nullable=False)
    current_stage: Mapped[str] = mapped_column(String(80), default="queued", nullable=False)
    active_tool: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    active_confirmed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    selected_tools_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    findings_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    log_output: Mapped[str] = mapped_column(Text, default="", nullable=False)
    summary_text: Mapped[str] = mapped_column(Text, default="", server_default="", nullable=False)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_seconds: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    findings: Mapped[List["ExternalFinding"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )


class ExternalFinding(Base):
    __tablename__ = "external_findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    scan_id: Mapped[int] = mapped_column(
        ForeignKey("external_scan_runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    target_id: Mapped[int] = mapped_column(
        ForeignKey("external_targets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    fingerprint: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    severity: Mapped[str] = mapped_column(String(24), nullable=False)
    confidence: Mapped[str] = mapped_column(String(24), default="Medium", nullable=False)
    affected_asset: Mapped[str] = mapped_column(String(500), default="", nullable=False)
    evidence: Mapped[str] = mapped_column(Text, default="", nullable=False)
    source_tool: Mapped[str] = mapped_column(String(64), nullable=False)
    cwe_id: Mapped[Optional[str]] = mapped_column(String(40), nullable=True)
    owasp_category: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    recommendation: Mapped[str] = mapped_column(Text, default="", nullable=False)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    # Triage state, mirroring Finding. server_default lets init_db add these to older databases.
    status: Mapped[str] = mapped_column(String(32), default="open", server_default="open", nullable=False, index=True)
    priority_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    ai_analysis_json: Mapped[str] = mapped_column(Text, default="{}", server_default="{}", nullable=False)
    updated_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True, onupdate=utcnow)

    scan: Mapped["ExternalScanRun"] = relationship(back_populates="findings")
