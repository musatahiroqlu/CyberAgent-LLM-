import React, { useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { Bot, CheckCircle2, Search, ShieldCheck, Wrench } from 'lucide-react';
import { api } from '../services/api';
import type { Finding, FindingAIAnalysisItem, VerificationResult } from '../types';
import { PageHeader, SeverityBadge, StatusBadge } from '../components/ui/Badges';

export function FindingsPage() {
  const [searchParams] = useSearchParams();
  const [findings, setFindings] = useState<Finding[]>([]);
  const [selected, setSelected] = useState<Finding | null>(null);
  const [verifications, setVerifications] = useState<VerificationResult[]>([]);
  const [aiHistory, setAiHistory] = useState<FindingAIAnalysisItem[]>([]);
  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState('');
  const [status, setStatus] = useState('');
  const [tool, setTool] = useState('');
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);

  const scanFilter = searchParams.get('scan_id') || '';

  const load = async () => {
    const data = await api.getFindings({
      scan_id: scanFilter || undefined,
      severity: severity || undefined,
      status: status || undefined,
      tool: tool || undefined,
      search: search || undefined,
    });
    setFindings(data);
    const idParam = searchParams.get('id');
    if (idParam && !selected) {
      const match = data.find((f) => f.id === Number(idParam));
      if (match) selectFinding(match);
    }
  };

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [severity, status, tool, scanFilter]);

  const selectFinding = async (f: Finding) => {
    setSelected(f);
    setMsg(null);
    try {
      const [v, h] = await Promise.all([
        api.getVerifications(f.id),
        api.getFindingAIHistory(f.id),
      ]);
      setVerifications(v);
      setAiHistory(h);
    } catch {
      setVerifications([]);
      setAiHistory([]);
    }
  };

  const handleAnalyze = async () => {
    if (!selected) return;
    setBusy(true);
    setMsg(null);
    try {
      const res = await api.analyzeFindingAI(selected.id);
      const [refreshed, hist] = await Promise.all([
        api.getFinding(selected.id),
        api.getFindingAIHistory(selected.id),
      ]);
      setSelected(refreshed);
      setAiHistory(hist);
      await load();
      setMsg(`AI analysis completed using ${res.model_used}.`);
    } catch (e: any) {
      setMsg(`Error: ${e.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleVerify = async () => {
    if (!selected) return;
    setBusy(true);
    setMsg(null);
    try {
      const res = await api.verifyFinding(selected.id);
      const refreshed = await api.getFinding(selected.id);
      setSelected(refreshed);
      const v = await api.getVerifications(selected.id);
      setVerifications(v);
      await load();
      setMsg(`Verification finished: ${res.status}`);
    } catch (e: any) {
      setMsg(`Error: ${e.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleStatusChange = async (newStatus: string) => {
    if (!selected) return;
    const updated = await api.updateFinding(selected.id, { status: newStatus });
    setSelected(updated);
    await load();
  };

  return (
    <div>
      <PageHeader
        title="Vulnerability Findings"
        subtitle={
          scanFilter
            ? `Showing deduplicated findings for Scan #${scanFilter}.`
            : 'Search, filter, triage with local AI, and verify vulnerabilities across all projects.'
        }
      />

      {/* Filter Bar */}
      <div className="cyber-card mb-5 grid grid-cols-1 gap-3 p-4 md:grid-cols-5">
        <div className="relative md:col-span-2">
          <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-muted" />
          <input
            className="cyber-input pl-9"
            placeholder="Search title, file, CWE..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && load()}
          />
        </div>
        <select className="cyber-input" value={severity} onChange={(e) => setSeverity(e.target.value)}>
          <option value="">All Severities</option>
          {['Critical', 'High', 'Medium', 'Low', 'Informational'].map((s) => (
            <option key={s} value={s}>{s}</option>
          ))}
        </select>
        <select className="cyber-input" value={status} onChange={(e) => setStatus(e.target.value)}>
          <option value="">All Statuses</option>
          {['open', 'confirmed', 'in_remediation', 'fixed', 'false_positive', 'accepted_risk'].map((s) => (
            <option key={s} value={s}>{s.replace(/_/g, ' ')}</option>
          ))}
        </select>
        <select className="cyber-input" value={tool} onChange={(e) => setTool(e.target.value)}>
          <option value="">All Tools</option>
          {['semgrep', 'gitleaks', 'trivy', 'dependency_analyzer', 'http_inspector', 'nmap', 'owasp_zap'].map((t) => (
            <option key={t} value={t}>{t}</option>
          ))}
        </select>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        {/* Findings Table */}
        <div className="cyber-card overflow-hidden lg:col-span-6">
          <div className="max-h-[680px] overflow-y-auto divide-y divide-line">
            {findings.length === 0 ? (
              <div className="p-10 text-center text-sm text-muted">No matching findings.</div>
            ) : (
              findings.map((f) => (
                <button
                  key={f.id}
                  onClick={() => selectFinding(f)}
                  className={`w-full p-4 text-left transition hover:bg-elevated/60 ${
                    selected?.id === f.id ? 'bg-accent/10 border-l-2 border-l-accent' : ''
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <SeverityBadge severity={f.severity} />
                      <StatusBadge status={f.status} />
                      {f.occurrence_count > 1 && (
                        <span className="rounded bg-elevated px-1.5 py-0.5 text-[10px] text-muted">
                          ×{f.occurrence_count}
                        </span>
                      )}
                    </div>
                    <span className="font-mono text-[11px] text-muted">{f.detection_tool}</span>
                  </div>
                  <div className="mt-1.5 text-sm font-semibold text-foreground">{f.title}</div>
                  <div className="mt-0.5 truncate font-mono text-[11px] text-muted">
                    {f.affected_location}
                    {f.line_number ? `:${f.line_number}` : ''}
                  </div>
                </button>
              ))
            )}
          </div>
        </div>

        {/* Detail Pane */}
        <div className="cyber-card p-5 lg:col-span-6">
          {!selected ? (
            <div className="flex h-64 items-center justify-center text-sm text-muted">
              Select a finding to inspect evidence, classification, AI analysis, and remediation.
            </div>
          ) : (
            <div className="space-y-4">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={selected.severity} />
                    <StatusBadge status={selected.verification_status} />
                    <span className="rounded bg-elevated px-2 py-0.5 text-[11px] text-muted">
                      {selected.is_ai_hypothesis ? 'AI Hypothesis' : `Verified Tool: ${selected.detection_tool}`}
                    </span>
                  </div>
                  <h2 className="mt-2 text-lg font-semibold text-foreground">{selected.title}</h2>
                </div>
                <select
                  className="cyber-input w-40 py-1.5 text-xs"
                  value={selected.status}
                  onChange={(e) => handleStatusChange(e.target.value)}
                >
                  {['open', 'confirmed', 'in_remediation', 'fixed', 'false_positive', 'accepted_risk'].map((s) => (
                    <option key={s} value={s}>{s.replace(/_/g, ' ')}</option>
                  ))}
                </select>
              </div>

              <div className="grid grid-cols-2 gap-2 rounded-lg bg-elevated/40 p-3 text-xs sm:grid-cols-4">
                <div><span className="text-muted block">CVSS</span><strong>{selected.cvss_score ?? 'Not reported'}</strong></div>
                <div><span className="text-muted block">CWE</span><strong>{selected.cwe_id || 'Not reported'}</strong></div>
                <div><span className="text-muted block">Confidence</span><strong>{selected.confidence}</strong></div>
                <div><span className="text-muted block">Priority</span><strong>{selected.priority_score ?? '—'}/100</strong></div>
              </div>

              <div className="text-xs">
                <div className="font-semibold text-muted">Affected Location</div>
                <div className="mt-1 rounded bg-[#04070e] px-3 py-2 font-mono text-sky-300">
                  {selected.affected_location}
                  {selected.line_number ? ` (line ${selected.line_number})` : ''}
                </div>
              </div>

              {selected.owasp_category && (
                <div className="text-xs">
                  <span className="font-semibold text-muted">OWASP:</span>{' '}
                  <span className="text-foreground">{selected.owasp_category}</span>
                </div>
              )}

              <div className="text-xs">
                <div className="font-semibold text-muted">Evidence (Redacted)</div>
                <pre className="mt-1 max-h-40 overflow-auto rounded-lg bg-[#04070e] p-3 font-mono text-[11px] text-emerald-300 whitespace-pre-wrap">
                  {selected.evidence || 'No evidence snippet provided.'}
                </pre>
              </div>

              <div className="space-y-2 text-xs">
                <div>
                  <span className="font-semibold text-muted">Technical Explanation: </span>
                  <span className="text-foreground/90">{selected.technical_explanation || 'N/A'}</span>
                </div>
                <div>
                  <span className="font-semibold text-muted">Potential Impact: </span>
                  <span className="text-foreground/90">{selected.potential_impact || 'N/A'}</span>
                </div>
                <div>
                  <span className="font-semibold text-muted">Recommended Remediation: </span>
                  <span className="text-foreground/90">{selected.recommended_remediation || 'N/A'}</span>
                </div>
              </div>

              {selected.ai_analysis?.analyzed_by_ai && (
                <div className="rounded-lg border border-violet-500/30 bg-violet-500/10 p-3 text-xs space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-semibold text-violet-300">
                      AI Security Intelligence ({selected.ai_analysis.model})
                    </span>
                    <span className="text-[11px] text-muted">
                      {selected.ai_analysis.confidence_level || 'AI Hypothesis'}
                    </span>
                  </div>
                  <p className="text-foreground/90">
                    {selected.ai_analysis.executive_summary || selected.ai_analysis.summary}
                  </p>
                  <div className="grid grid-cols-2 gap-2 rounded bg-surface/60 p-2 text-[11px] sm:grid-cols-3">
                    <div>
                      <span className="text-muted block">AI Severity</span>
                      <strong>{selected.ai_analysis.ai_severity || '—'}</strong>
                    </div>
                    <div>
                      <span className="text-muted block">AI Priority</span>
                      <strong>{selected.ai_analysis.priority_score ?? '—'}/100</strong>
                    </div>
                    <div>
                      <span className="text-muted block">False Positive</span>
                      <strong>
                        {selected.ai_analysis.false_positive_assessment?.status || 'Needs Verification'}
                        {selected.ai_analysis.false_positive_assessment?.confidence_score !== undefined
                          ? ` (${selected.ai_analysis.false_positive_assessment.confidence_score}%)`
                          : ''}
                      </strong>
                    </div>
                  </div>
                  {selected.ai_analysis.remediation?.recommended_solution && (
                    <div className="text-foreground/90">
                      <span className="font-semibold text-muted">Remediation: </span>
                      {selected.ai_analysis.remediation.recommended_solution}
                    </div>
                  )}
                  {aiHistory.length > 1 && (
                    <div className="border-t border-violet-500/20 pt-1.5 text-[11px] text-muted">
                      Analysis History: {aiHistory.length} run(s) recorded
                    </div>
                  )}
                </div>
              )}

              {msg && <div className="rounded bg-elevated px-3 py-2 text-xs text-emerald-400">{msg}</div>}

              <div className="flex flex-wrap gap-2 pt-1">
                <button onClick={handleAnalyze} disabled={busy} className="cyber-btn-secondary text-xs">
                  <Bot className="h-3.5 w-3.5 text-violet-400" />
                  Analyze with Local AI
                </button>
                <Link to={`/remediation?finding_id=${selected.id}`} className="cyber-btn-primary text-xs">
                  <Wrench className="h-3.5 w-3.5" />
                  Propose Remediation
                </Link>
                <button onClick={handleVerify} disabled={busy} className="cyber-btn-secondary text-xs">
                  <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
                  Re-Scan & Verify
                </button>
              </div>

              {verifications.length > 0 && (
                <div className="border-t border-line pt-3">
                  <div className="mb-2 flex items-center gap-1.5 text-xs font-semibold text-muted">
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    Verification History
                  </div>
                  <div className="space-y-1.5">
                    {verifications.map((v) => (
                      <div key={v.id} className="rounded bg-elevated/50 px-3 py-2 text-xs">
                        <div className="flex items-center justify-between">
                          <span className="font-mono text-muted">{v.tool_name}</span>
                          <StatusBadge status={v.status} />
                        </div>
                        <p className="mt-1 text-muted">{v.evidence}</p>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
