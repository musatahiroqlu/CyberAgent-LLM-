import type {
  AIOverview,
  AnalystReference,
  ExternalFindingRead,
  AppSettings,
  AuditLogItem,
  DashboardData,
  ExternalScanRun,
  ExternalTargetItem,
  Finding,
  FindingAIAnalysisItem,
  OllamaModelInfo,
  OllamaStatus,
  PassiveReconRun,
  Project,
  RemediationProposal,
  ReportItem,
  Scan,
  SelectedModelResponse,
  Target,
  TargetScopeInfo,
  ToolStatus,
  VerificationResult,
} from '../types';

const BASE = '/api';

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const res = await fetch(`${BASE}${path}`, {
    headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
    ...options,
  });
  if (!res.ok) {
    let detail = `Request failed (${res.status})`;
    try {
      const err = await res.json();
      detail = err.detail || detail;
    } catch {
      // ignore json parse error
    }
    throw new Error(detail);
  }
  return res.json();
}

export const api = {
  getDashboard: () => request<DashboardData>('/dashboard'),
  getWorkspaceDirs: () => request<{ name: string; path: string }[]>('/workspace/directories'),

  // Projects & targets
  getProjects: () => request<Project[]>('/projects'),
  createProject: (body: { name: string; description: string; source_path?: string | null }) =>
    request<Project>('/projects', { method: 'POST', body: JSON.stringify(body) }),
  deleteProject: (id: number) => request<{ deleted: boolean }>(`/projects/${id}`, { method: 'DELETE' }),
  addTarget: (
    projectId: number,
    body: { name: string; target_type: 'web_app' | 'source_dir' | 'local_host'; value: string; notes?: string }
  ) => request<Target>(`/projects/${projectId}/targets`, { method: 'POST', body: JSON.stringify(body) }),
  deleteTarget: (targetId: number) => request<{ deleted: boolean }>(`/targets/${targetId}`, { method: 'DELETE' }),

  // Scans
  previewScanPlan: (body: {
    project_id: number;
    target_id?: number | null;
    categories: string[];
    tools: string[];
    intensity: string;
    active_scan_approved: boolean;
    run_ai_analysis: boolean;
  }) => request<Record<string, any>>('/scans/plan', { method: 'POST', body: JSON.stringify(body) }),
  startScan: (body: {
    project_id: number;
    target_id?: number | null;
    categories: string[];
    tools: string[];
    intensity: string;
    active_scan_approved: boolean;
    run_ai_analysis: boolean;
  }) => request<Scan>('/scans', { method: 'POST', body: JSON.stringify(body) }),
  getScans: (projectId?: number) =>
    request<Scan[]>(projectId ? `/scans?project_id=${projectId}` : '/scans'),
  getScan: (id: number) => request<Scan>(`/scans/${id}`),
  cancelScan: (id: number) => request<{ cancel_requested: boolean }>(`/scans/${id}/cancel`, { method: 'POST' }),
  compareScans: (baseId: number, targetId: number) =>
    request<{
      base_scan_id: number;
      target_scan_id: number;
      new_count: number;
      resolved_count: number;
      persisting_count: number;
      new_findings: Finding[];
      resolved_findings: Finding[];
      persisting_findings: Finding[];
    }>(`/scans/compare?base_scan_id=${baseId}&target_scan_id=${targetId}`),

  // Findings
  getFindings: (params: Record<string, string | number | undefined>) => {
    const q = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== '') q.set(k, String(v));
    });
    const qs = q.toString();
    return request<Finding[]>(`/findings${qs ? `?${qs}` : ''}`);
  },
  getFinding: (id: number) => request<Finding>(`/findings/${id}`),
  updateFinding: (id: number, body: { status?: string; recommended_remediation?: string }) =>
    request<Finding>(`/findings/${id}`, { method: 'PATCH', body: JSON.stringify(body) }),
  analyzeFinding: (id: number) => request<Finding>(`/findings/${id}/analyze`, { method: 'POST' }),
  // External findings (results of authorized external scans)
  getExternalFindings: (params: Record<string, string | number | boolean | undefined> = {}) => {
    const q = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== '') q.set(k, String(v));
    });
    const qs = q.toString();
    return request<ExternalFindingRead[]>(`/external-findings${qs ? `?${qs}` : ''}`);
  },
  getExternalFinding: (id: number) => request<ExternalFindingRead>(`/external-findings/${id}`),
  updateExternalFinding: (id: number, body: { status?: string }) =>
    request<ExternalFindingRead>(`/external-findings/${id}`, { method: 'PATCH', body: JSON.stringify(body) }),
  analyzeExternalFinding: (id: number) =>
    request<ExternalFindingRead>(`/external-findings/${id}/analyze`, { method: 'POST' }),
  getVerifications: (id: number) => request<VerificationResult[]>(`/findings/${id}/verifications`),
  verifyFinding: (id: number) => request<VerificationResult>(`/findings/${id}/verify`, { method: 'POST' }),

  // Remediation
  getProposals: (findingId?: number) =>
    request<RemediationProposal[]>(
      findingId ? `/remediation/proposals?finding_id=${findingId}` : '/remediation/proposals'
    ),
  proposeRemediation: (findingId: number) =>
    request<RemediationProposal>('/remediation/propose', {
      method: 'POST',
      body: JSON.stringify({ finding_id: findingId }),
    }),
  decideRemediation: (proposalId: number, approved: boolean, reason = '') =>
    request<RemediationProposal>(`/remediation/proposals/${proposalId}/decide`, {
      method: 'POST',
      body: JSON.stringify({ approved, reason }),
    }),
  rollbackRemediation: (proposalId: number) =>
    request<RemediationProposal>(`/remediation/proposals/${proposalId}/rollback`, { method: 'POST' }),

  // AI Analyst
  analystChat: (body: {
    question: string;
    project_id?: number;
    scan_id?: number;
    finding_id?: number;
    external_target_id?: number;
    external_scan_id?: number;
    external_finding_id?: number;
  }) =>
    request<{
      answer: string;
      referenced_findings: AnalystReference[];
      evidence_summary: string[];
      model_used: string;
      ollama_connected: boolean;
      is_ai_hypothesis: boolean;
      warnings: string[];
    }>('/analyst/chat', { method: 'POST', body: JSON.stringify(body) }),

  // Tools, Ollama & Models, Reports, Settings
  getTools: (refresh = false) => request<ToolStatus[]>(`/tools${refresh ? '?refresh=true' : ''}`),
  getOllamaStatus: () => request<OllamaStatus>('/models/status'),
  getModels: () => request<OllamaModelInfo[]>('/models'),
  getSelectedModel: () => request<SelectedModelResponse>('/models/selected'),
  setSelectedModel: (model: string, base_url?: string) =>
    request<SelectedModelResponse>('/models/selected', {
      method: 'PUT',
      body: JSON.stringify({ model, base_url }),
    }),
  getReports: () => request<ReportItem[]>('/reports'),
  /** Report for a local scan ({ scan_id }) or an external scan run ({ external_scan_id }). */
  generateReport: (source: { scan_id: number } | { external_scan_id: number }, format: 'html' | 'json' | 'markdown') =>
    request<{ filename: string; kind?: 'local' | 'external'; source_id?: number | null; format: string; size_bytes: number; download_url: string }>(
      '/reports/generate',
      { method: 'POST', body: JSON.stringify({ ...source, format }) }
    ),
  /** Reads a generated report through the existing download endpoint, as text (for preview). */
  getReportText: async (filename: string): Promise<string> => {
    const res = await fetch(`${BASE}/reports/download/${encodeURIComponent(filename)}`);
    if (!res.ok) throw new Error(`Request failed (${res.status})`);
    return res.text();
  },
  getSettings: () => request<AppSettings>('/settings'),
  updateSettings: (body: Partial<AppSettings>) =>
    request<AppSettings>('/settings', { method: 'PATCH', body: JSON.stringify(body) }),
  getAuditLogs: (limit = 50) => request<AuditLogItem[]>(`/audit-logs?limit=${limit}`),

  // External Targets (Stage 2)
  getExternalTargets: () => request<ExternalTargetItem[]>('/external-targets'),
  validateExternalTarget: (raw_input: string) =>
    request<{ valid: boolean; target_type?: string; normalized_target?: string; default_scope?: TargetScopeInfo; error?: string }>(
      '/external-targets/validate',
      { method: 'POST', body: JSON.stringify({ raw_input }) }
    ),
  createExternalTarget: (body: {
    name: string;
    raw_input: string;
    description: string;
    confirm_authorization: boolean;
    authorization_notes?: string;
  }) => request<ExternalTargetItem>('/external-targets', { method: 'POST', body: JSON.stringify(body) }),
  getExternalTarget: (id: number) => request<ExternalTargetItem>(`/external-targets/${id}`),
  updateExternalTarget: (id: number, body: { name?: string; description?: string; status?: string }) =>
    request<ExternalTargetItem>(`/external-targets/${id}`, { method: 'PATCH', body: JSON.stringify(body) }),
  deleteExternalTarget: (id: number) =>
    request<{ deleted: boolean }>(`/external-targets/${id}`, { method: 'DELETE' }),
  confirmExternalAuth: (id: number, confirmed: boolean, authorization_notes = '') =>
    request(`/external-targets/${id}/authorization/confirm`, {
      method: 'POST',
      body: JSON.stringify({ confirmed, authorization_notes }),
    }),
  revokeExternalAuth: (id: number, reason = '') =>
    request(`/external-targets/${id}/authorization/revoke`, {
      method: 'POST',
      body: JSON.stringify({ reason }),
    }),
  updateExternalScope: (id: number, scope: Omit<TargetScopeInfo, 'updated_at' | 'warnings'>) =>
    request<TargetScopeInfo>(`/external-targets/${id}/scope`, {
      method: 'PUT',
      body: JSON.stringify(scope),
    }),

  // Passive Reconnaissance (Stage 3)
  startPassiveRecon: (targetId: number) =>
    request<PassiveReconRun>(`/recon/${targetId}/start`, { method: 'POST' }),
  getReconResults: (targetId: number) =>
    request<{ target_id: number; has_results: boolean; run: PassiveReconRun | null }>(
      `/recon/${targetId}/results`
    ),
  getReconHistory: (targetId: number) =>
    request<PassiveReconRun[]>(`/recon/${targetId}/history`),

  // AI Security Analysis (Stage 5)
  analyzeFindingAI: (findingId: number) =>
    request<FindingAIAnalysisItem>(`/ai/analyze/${findingId}`, { method: 'POST' }),
  getFindingAIAnalysis: (findingId: number) =>
    request<{ finding_id: number; has_analysis: boolean; analysis: FindingAIAnalysisItem | null }>(
      `/ai/analysis/${findingId}`
    ),
  getFindingAIHistory: (findingId: number) =>
    request<FindingAIAnalysisItem[]>(`/ai/analysis/${findingId}/history`),
  getAIOverview: () => request<AIOverview>('/ai/overview'),

  // External Security Scanning (Stage 4)
  getExternalScanProfiles: () => request<Record<string, any>>('/external-scans/profiles'),
  startExternalScan: (targetId: number, profile: string, active_confirmed: boolean) =>
    request<ExternalScanRun>(`/external-scans/${targetId}/start`, {
      method: 'POST',
      body: JSON.stringify({ profile, active_confirmed }),
    }),
  stopExternalScan: (scanId: number) =>
    request<{ scan_id: number; stop_requested: boolean }>(`/external-scans/${scanId}/stop`, {
      method: 'POST',
    }),
  getExternalScanHistory: (targetId: number) =>
    request<ExternalScanRun[]>(`/external-scans/${targetId}/history`),
  getExternalScanRun: (scanId: number) =>
    request<ExternalScanRun>(`/external-scans/run/${scanId}`),
};

export function createScanWebSocket(scanId?: number): WebSocket {
  const proto = window.location.protocol === 'https:' ? 'wss' : 'ws';
  const path = scanId ? `/ws/scans/${scanId}` : '/ws/scans';
  return new WebSocket(`${proto}://${window.location.host}${path}`);
}
