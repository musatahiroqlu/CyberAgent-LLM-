"""Pydantic request and response schemas for CyberAgent API."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, model_validator

SeverityLiteral = Literal["Critical", "High", "Medium", "Low", "Informational"]
FindingStatusLiteral = Literal[
    "open", "confirmed", "in_remediation", "fixed", "false_positive", "accepted_risk"
]
ScanIntensityLiteral = Literal["passive", "standard", "deep"]
TargetTypeLiteral = Literal["web_app", "source_dir", "local_host"]


# --- Projects & Targets ---

class ProjectCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    description: str = Field(default="", max_length=2000)
    source_path: Optional[str] = Field(default=None, max_length=500)


class ProjectUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=120)
    description: Optional[str] = Field(default=None, max_length=2000)
    source_path: Optional[str] = Field(default=None, max_length=500)


class TargetCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    target_type: TargetTypeLiteral
    value: str = Field(..., min_length=1, max_length=500)
    authorized: bool = True
    notes: str = Field(default="", max_length=1000)


class TargetRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    project_id: int
    name: str
    target_type: str
    value: str
    authorized: bool
    notes: str
    created_at: datetime


class ProjectRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    name: str
    description: str
    source_path: Optional[str]
    tech_stack: Dict[str, Any] = Field(default_factory=dict)
    created_at: datetime
    updated_at: datetime
    targets: List[TargetRead] = Field(default_factory=list)
    scans_count: int = 0
    findings_count: int = 0


# --- Scans ---

class ScanCreate(BaseModel):
    project_id: int
    target_id: Optional[int] = None
    categories: List[str] = Field(default_factory=list, min_length=1)
    tools: List[str] = Field(default_factory=list)
    intensity: ScanIntensityLiteral = "standard"
    active_scan_approved: bool = False
    run_ai_analysis: bool = True


class ScanTaskRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    scan_id: int
    tool_name: str
    stage_name: str
    status: str
    command_summary: str
    findings_found: int
    log_output: str
    error_message: Optional[str]
    started_at: Optional[datetime]
    completed_at: Optional[datetime]
    duration_seconds: Optional[float]


class ScanRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    project_id: int
    project_name: Optional[str] = None
    target_id: Optional[int]
    target_display: str
    categories: List[str] = Field(default_factory=list)
    selected_tools: List[str] = Field(default_factory=list)
    intensity: str
    status: str
    current_stage: str
    active_tool: Optional[str]
    active_scan_approved: bool
    agent_plan: Dict[str, Any] = Field(default_factory=dict)
    summary_text: str
    error_message: Optional[str]
    findings_count: int
    started_at: Optional[datetime]
    completed_at: Optional[datetime]
    duration_seconds: Optional[float]
    created_at: datetime
    tasks: List[ScanTaskRead] = Field(default_factory=list)


# --- Findings ---

class FindingRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    project_id: int
    project_name: Optional[str] = None
    scan_id: int
    fingerprint: str
    title: str
    severity: str
    cvss_score: Optional[float]
    confidence: str
    cwe_id: Optional[str]
    owasp_category: Optional[str]
    affected_location: str
    line_number: Optional[int]
    evidence: str
    detection_tool: str
    rule_id: Optional[str]
    technical_explanation: str
    potential_impact: str
    recommended_remediation: str
    ai_analysis: Dict[str, Any] = Field(default_factory=dict)
    is_ai_hypothesis: bool
    priority_score: Optional[float]
    status: str
    verification_status: str
    occurrence_count: int
    created_at: datetime
    updated_at: datetime


class FindingUpdate(BaseModel):
    status: Optional[FindingStatusLiteral] = None
    recommended_remediation: Optional[str] = None


class ExternalFindingRead(BaseModel):
    """An external-scan finding in the same field vocabulary as FindingRead."""
    id: int
    source: Literal["external"] = "external"
    target_id: int
    target_name: Optional[str] = None
    target_value: Optional[str] = None
    scan_id: int
    fingerprint: str
    title: str
    severity: str
    confidence: str
    cwe_id: Optional[str]
    owasp_category: Optional[str]
    affected_location: str
    evidence: str
    detection_tool: str
    technical_explanation: str
    recommended_remediation: str
    ai_analysis: Dict[str, Any] = Field(default_factory=dict)
    is_ai_hypothesis: bool
    priority_score: Optional[float]
    status: str
    occurrence_count: int
    created_at: datetime
    updated_at: datetime


class ExternalFindingUpdate(BaseModel):
    status: Optional[FindingStatusLiteral] = None


# --- Remediation & Verification ---

class RemediationGenerateRequest(BaseModel):
    finding_id: int


class RemediationDecisionRequest(BaseModel):
    approved: bool
    reason: str = ""


class RemediationProposalRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    finding_id: int
    file_path: str
    original_code: str
    proposed_code: str
    unified_diff: str
    explanation: str
    model_used: Optional[str]
    status: str
    backup_path: Optional[str]
    approved_at: Optional[datetime]
    applied_at: Optional[datetime]
    created_at: datetime


class VerificationResultRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    finding_id: int
    proposal_id: Optional[int]
    tool_name: str
    status: str
    evidence: str
    checked_at: datetime


# --- AI Analyst ---

class AnalystChatRequest(BaseModel):
    question: str = Field(..., min_length=2, max_length=4000)
    project_id: Optional[int] = None
    scan_id: Optional[int] = None
    finding_id: Optional[int] = None
    # External scope; when any is set the answer is grounded in external findings only.
    external_target_id: Optional[int] = None
    external_scan_id: Optional[int] = None
    external_finding_id: Optional[int] = None


class AnalystChatResponse(BaseModel):
    answer: str
    referenced_findings: List[Dict[str, Any]] = Field(default_factory=list)
    evidence_summary: List[str] = Field(default_factory=list)
    model_used: str
    ollama_connected: bool
    is_ai_hypothesis: bool = True
    warnings: List[str] = Field(default_factory=list)


# --- Tools & Settings ---

class ToolStatusRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    name: str
    display_name: str
    category: str
    installed: bool
    version: Optional[str]
    executable_path: Optional[str]
    status: str
    install_method: str
    last_checked_at: Optional[datetime]
    notes: str


class OllamaModelInfo(BaseModel):
    name: str
    size_bytes: Optional[int] = None
    size_gb: Optional[float] = None
    family: Optional[str] = None
    parameter_size: Optional[str] = None
    quantization_level: Optional[str] = None
    modified_at: Optional[str] = None
    resource_warning: Optional[str] = None


class OllamaStatusRead(BaseModel):
    connected: bool
    base_url: str
    configured_model: str
    model_available: bool
    available_models: List[str] = Field(default_factory=list)
    models: List[OllamaModelInfo] = Field(default_factory=list)
    error: Optional[str] = None


class SelectedModelRead(BaseModel):
    selected_model: str
    base_url: str
    connected: bool
    model_available: bool
    error: Optional[str] = None


class SelectedModelUpdate(BaseModel):
    model: str = Field(..., min_length=1, max_length=200)
    base_url: Optional[str] = None


class SettingsUpdateRequest(BaseModel):
    ollama_base_url: Optional[str] = None
    ollama_default_model: Optional[str] = None
    allow_external_targets: Optional[bool] = None
    require_approval_for_active_scans: Optional[bool] = None
    require_approval_for_remediation: Optional[bool] = None
    default_tool_timeout_seconds: Optional[int] = Field(default=None, ge=15, le=900)
    theme: Optional[Literal["dark", "light"]] = None


class ReportCreateRequest(BaseModel):
    """Exactly one of scan_id (local scan) or external_scan_id (external scan run)."""
    scan_id: Optional[int] = None
    external_scan_id: Optional[int] = None
    format: Literal["html", "json", "markdown"]

    @model_validator(mode="after")
    def _one_source(self) -> "ReportCreateRequest":
        if (self.scan_id is None) == (self.external_scan_id is None):
            raise ValueError("Give exactly one of scan_id or external_scan_id.")
        return self
