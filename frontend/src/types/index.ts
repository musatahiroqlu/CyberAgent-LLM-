export type Severity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Informational';

export interface Target {
  id: number;
  project_id: number;
  name: string;
  target_type: 'web_app' | 'source_dir' | 'local_host';
  value: string;
  authorized: boolean;
  notes: string;
  created_at: string;
}

export interface Project {
  id: number;
  name: string;
  description: string;
  source_path: string | null;
  tech_stack: {
    languages?: { name: string; files: number }[];
    frameworks?: string[];
    manifests?: string[];
    file_count?: number;
  };
  created_at: string;
  updated_at: string;
  targets: Target[];
  scans_count: number;
  findings_count: number;
}

export interface ScanTask {
  id: number;
  scan_id: number;
  tool_name: string;
  stage_name: string;
  status: string;
  command_summary: string;
  findings_found: number;
  log_output: string;
  error_message: string | null;
  started_at: string | null;
  completed_at: string | null;
  duration_seconds: number | null;
}

export interface Scan {
  id: number;
  project_id: number;
  project_name: string | null;
  target_id: number | null;
  target_display: string;
  categories: string[];
  selected_tools: string[];
  intensity: string;
  status: string;
  current_stage: string;
  active_tool: string | null;
  active_scan_approved: boolean;
  agent_plan: Record<string, any>;
  summary_text: string;
  error_message: string | null;
  findings_count: number;
  started_at: string | null;
  completed_at: string | null;
  duration_seconds: number | null;
  created_at: string;
  tasks: ScanTask[];
}

/** Where a finding came from: a local project scan or an authorized external scan. */
export type FindingSource = 'local' | 'external';

export interface Finding {
  id: number;
  /** Absent on findings from /findings (always local). */
  source?: FindingSource;
  /** External findings only. */
  target_id?: number | null;
  target_name?: string | null;
  target_value?: string | null;
  project_id: number;
  project_name: string | null;
  scan_id: number;
  fingerprint: string;
  title: string;
  severity: Severity;
  cvss_score: number | null;
  confidence: string;
  cwe_id: string | null;
  owasp_category: string | null;
  affected_location: string;
  line_number: number | null;
  evidence: string;
  detection_tool: string;
  rule_id: string | null;
  technical_explanation: string;
  potential_impact: string;
  recommended_remediation: string;
  ai_analysis: Record<string, any>;
  is_ai_hypothesis: boolean;
  priority_score: number | null;
  status: string;
  verification_status: string;
  occurrence_count: number;
  created_at: string;
  updated_at: string;
}

export interface RemediationProposal {
  id: number;
  finding_id: number;
  file_path: string;
  original_code: string;
  proposed_code: string;
  unified_diff: string;
  explanation: string;
  model_used: string | null;
  status: string;
  backup_path: string | null;
  approved_at: string | null;
  applied_at: string | null;
  created_at: string;
}

export interface VerificationResult {
  id: number;
  finding_id: number;
  proposal_id: number | null;
  tool_name: string;
  status: string;
  evidence: string;
  checked_at: string;
}

export interface ToolStatus {
  name: string;
  display_name: string;
  category: string;
  installed: boolean;
  version: string | null;
  executable_path: string | null;
  status: string;
  install_method: string;
  last_checked_at: string | null;
  notes: string;
}

export interface OllamaModelInfo {
  name: string;
  size_bytes: number | null;
  size_gb: number | null;
  family: string | null;
  parameter_size: string | null;
  quantization_level: string | null;
  modified_at: string | null;
  resource_warning: string | null;
}

export interface OllamaStatus {
  connected: boolean;
  base_url: string;
  configured_model: string;
  model_available: boolean;
  available_models: string[];
  models?: OllamaModelInfo[];
  error: string | null;
}

export interface SelectedModelResponse {
  selected_model: string;
  base_url: string;
  connected: boolean;
  model_available: boolean;
  error: string | null;
}

export interface DashboardData {
  metrics: {
    total_projects: number;
    total_scans: number;
    total_findings: number;
    open_findings: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    informational: number;
    posture_score: number | null;
    /** Breakdown by source; total_scans and the finding totals include both. */
    local_scans?: number;
    external_scans?: number;
    external_findings?: number;
    local_open_findings?: number;
    external_open_findings?: number;
  };
  severity_distribution: { name: string; value: number }[];
  recent_scans: Scan[];
  latest_findings: Finding[];
  latest_external_findings?: ExternalFindingRead[];
  ollama: OllamaStatus;
  tools: ToolStatus[];
  active_scan_id: number | null;
}

export interface AppSettings {
  ollama_base_url: string;
  ollama_default_model: string;
  allow_external_targets: boolean;
  require_approval_for_active_scans: boolean;
  require_approval_for_remediation: boolean;
  default_tool_timeout_seconds: number;
  theme: 'dark' | 'light';
  workspace_dir: string;
  projects_dir: string;
  app_name: string;
  app_version: string;
}

export interface AuditLogItem {
  id: number;
  event_type: string;
  actor: string;
  target: string;
  status: string;
  details: Record<string, any>;
  created_at: string;
}

export interface ReportItem {
  filename: string;
  format: string;
  size_bytes: number;
  modified_at: number;
  /** Parsed from the filename by the backend; absent for files it did not generate. */
  kind?: FindingSource;
  source_id?: number | null;
}

export interface TargetAuthorizationInfo {
  authorization_status: 'pending' | 'approved' | 'revoked';
  confirmation_text_version: string;
  confirmed_at: string | null;
  authorization_notes: string;
}

export interface TargetScopeInfo {
  approved_hostnames: string[];
  approved_ips: string[];
  approved_ports: number[];
  approved_paths: string[];
  excluded_hostnames: string[];
  excluded_ips: string[];
  excluded_paths: string[];
  updated_at?: string | null;
  warnings: string[];
}

export interface ExternalTargetItem {
  id: number;
  name: string;
  original_input: string;
  normalized_target: string;
  target_type: 'domain' | 'url' | 'ip';
  description: string;
  status: string;
  created_at: string;
  updated_at: string;
  authorization: TargetAuthorizationInfo;
  scope: TargetScopeInfo;
}

export interface PassiveReconRun {
  id: number;
  target_id: number;
  status: string;
  started_at: string;
  completed_at: string | null;
  duration_seconds: number | null;
  error_message: string | null;
  dns: Record<string, any>;
  subdomains: {
    subdomain: string;
    source: string;
    discovered_at: string;
    verified: boolean;
    in_approved_scope: boolean;
  }[];
  tls: Record<string, any>;
  http: Record<string, any>;
  technologies: { name: string; category: string; confidence: string; evidence: string }[];
  public_web: Record<string, any>;
}

export interface FindingAIAnalysisItem {
  id: number;
  finding_id: number;
  model_used: string;
  status: string;
  ai_severity: string | null;
  priority_score: number | null;
  priority_category: string | null;
  confidence_score: number | null;
  false_positive_status: string;
  analysis: Record<string, any>;
  error_message: string | null;
  created_at: string | null;
}

export interface AIOverview {
  total_analyzed: number;
  needs_verification: number;
  likely_true_positives: number;
  likely_false_positives: number;
  high_priority_count: number;
}

export interface ExternalFindingItem {
  id: number;
  scan_id: number;
  target_id: number;
  title: string;
  description: string;
  severity: Severity;
  confidence: string;
  affected_asset: string;
  evidence: string;
  source_tool: string;
  cwe_id: string | null;
  owasp_category: string | null;
  recommendation: string;
  detected_at: string | null;
  status?: string;
  priority_score?: number | null;
  ai_analysis?: Record<string, unknown>;
}

/** GET /external-findings: an external finding in FindingRead's vocabulary. */
export interface ExternalFindingRead {
  id: number;
  source: 'external';
  target_id: number;
  target_name: string | null;
  target_value: string | null;
  scan_id: number;
  fingerprint: string;
  title: string;
  severity: Severity;
  confidence: string;
  cwe_id: string | null;
  owasp_category: string | null;
  affected_location: string;
  evidence: string;
  detection_tool: string;
  technical_explanation: string;
  recommended_remediation: string;
  ai_analysis: Record<string, any>;
  is_ai_hypothesis: boolean;
  priority_score: number | null;
  status: string;
  occurrence_count: number;
  created_at: string;
  updated_at: string;
}

export interface AnalystReference {
  id: number;
  source?: FindingSource;
  target_id?: number;
  scan_id?: number;
  title: string;
  severity: string;
  detection_tool: string;
  affected_location: string;
}

export interface ExternalScanRun {
  id: number;
  target_id: number;
  profile: string;
  status: string;
  current_stage: string;
  active_tool: string | null;
  active_confirmed: boolean;
  selected_tools: string[];
  findings_count: number;
  log_output: string;
  error_message: string | null;
  started_at: string | null;
  completed_at: string | null;
  duration_seconds: number | null;
  created_at: string | null;
  summary_text?: string;
  severity_counts?: Partial<Record<Severity, number>>;
  is_active?: boolean;
  findings?: ExternalFindingItem[];
}
