import React, { useEffect, useState } from 'react';
import { FileText, ListFilter, Play, Square, Terminal } from 'lucide-react';
import { api } from '../services/api';
import type { ExternalScanRun, ExternalTargetItem, ToolStatus } from '../types';
import { PageHeader, SeverityBadge, StatusBadge } from '../components/ui/Badges';
import { ButtonLink } from '../components/ui';

export function ExternalScansPage() {
  const [targets, setTargets] = useState<ExternalTargetItem[]>([]);
  const [profiles, setProfiles] = useState<Record<string, any>>({});
  const [tools, setTools] = useState<ToolStatus[]>([]);
  const [targetId, setTargetId] = useState<number | ''>('');
  const [profile, setProfile] = useState<string>('web_baseline');
  const [activeConfirmed, setActiveConfirmed] = useState(false);
  const [activeRun, setActiveRun] = useState<ExternalScanRun | null>(null);
  const [history, setHistory] = useState<ExternalScanRun[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [starting, setStarting] = useState(false);

  useEffect(() => {
    Promise.all([
      api.getExternalTargets(),
      api.getExternalScanProfiles(),
      api.getTools(),
    ]).then(([t, p, tl]) => {
      setTargets(t);
      setProfiles(p);
      setTools(tl);
      const approved = t.find((x) => x.authorization.authorization_status === 'approved');
      if (approved) setTargetId(approved.id);
      else if (t.length > 0) setTargetId(t[0].id);
    });
  }, []);

  useEffect(() => {
    if (!targetId) return;
    api.getExternalScanHistory(Number(targetId)).then((h) => {
      setHistory(h);
      if (h.length > 0) {
        api.getExternalScanRun(h[0].id).then(setActiveRun).catch(() => {});
      } else {
        setActiveRun(null);
      }
    });
  }, [targetId]);

  useEffect(() => {
    if (!activeRun || !['pending', 'running'].includes(activeRun.status)) return;
    const timer = window.setInterval(async () => {
      try {
        const updated = await api.getExternalScanRun(activeRun.id);
        setActiveRun(updated);
      } catch {
        // ignore transient
      }
    }, 2500);
    return () => window.clearInterval(timer);
  }, [activeRun]);

  const selectedTarget = targets.find((t) => t.id === targetId);
  const selectedProfile = profiles[profile];
  const requiresConfirm = Boolean(selectedProfile?.requires_confirmation);

  const handleStart = async () => {
    if (!targetId) return;
    setError(null);
    setStarting(true);
    try {
      const run = await api.startExternalScan(Number(targetId), profile, activeConfirmed);
      setActiveRun(run);
      const h = await api.getExternalScanHistory(Number(targetId));
      setHistory(h);
    } catch (e: any) {
      setError(e.message);
    } finally {
      setStarting(false);
    }
  };

  const handleStop = async () => {
    if (!activeRun) return;
    await api.stopExternalScan(activeRun.id);
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="External Security Scanning"
        subtitle="Run authorized, scope-enforced security assessments against registered external targets."
      />

      {error && (
        <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-400">
          {error}
        </div>
      )}

      {/* Scan Configuration */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <div className="cyber-card p-5 space-y-4 lg:col-span-7">
          <h2 className="text-sm font-semibold text-foreground">Scan Configuration</h2>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs text-muted">Authorized External Target</label>
              <select
                className="cyber-input"
                value={targetId}
                onChange={(e) => setTargetId(e.target.value ? Number(e.target.value) : '')}
              >
                {targets.length === 0 && <option value="">Register an external target first</option>}
                {targets.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name} ({t.normalized_target}) — {t.authorization.authorization_status}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="mb-1 block text-xs text-muted">Scanning Profile</label>
              <select
                className="cyber-input"
                value={profile}
                onChange={(e) => setProfile(e.target.value)}
              >
                {Object.entries(profiles).map(([key, val]: [string, any]) => (
                  <option key={key} value={key}>
                    {val.label}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {selectedProfile && (
            <div className="rounded-lg bg-elevated/40 p-3 text-xs space-y-1.5">
              <div className="text-foreground/90">{selectedProfile.description}</div>
              <div className="flex flex-wrap gap-2 pt-1">
                {(selectedProfile.tools || []).map((tname: string) => {
                  const info = tools.find((x) => x.name === tname);
                  return (
                    <span key={tname} className="inline-flex items-center gap-1.5 rounded bg-surface px-2 py-1 font-mono text-[11px]">
                      {tname}
                      <StatusBadge status={info?.installed ? 'available' : 'missing'} />
                    </span>
                  );
                })}
              </div>
            </div>
          )}

          {selectedTarget && (
            <div className="rounded-lg border border-line bg-elevated/30 p-3 text-xs">
              <div className="font-semibold text-muted">Approved Scope Summary</div>
              <div className="mt-1 text-foreground">
                Hosts: {selectedTarget.scope.approved_hostnames.join(', ') || 'None'} | IPs:{' '}
                {selectedTarget.scope.approved_ips.join(', ') || 'None'}
              </div>
            </div>
          )}

          <label className="flex cursor-pointer items-start gap-2 rounded-lg border border-line bg-elevated/40 p-3 text-xs text-foreground">
            <input
              type="checkbox"
              checked={activeConfirmed}
              onChange={(e) => setActiveConfirmed(e.target.checked)}
              className="mt-0.5 accent-violet-600"
            />
            <span>
              I confirm explicit authorization for this scan profile against the approved target scope
              {requiresConfirm ? ' (required for Comprehensive / Active scanning).' : '.'}
            </span>
          </label>

          <div className="flex gap-2">
            <button
              onClick={handleStart}
              disabled={
                starting ||
                !targetId ||
                selectedTarget?.authorization.authorization_status !== 'approved' ||
                (requiresConfirm && !activeConfirmed)
              }
              className="cyber-btn-primary"
            >
              <Play className="h-4 w-4" />
              {starting ? 'Starting...' : 'Start External Scan'}
            </button>
            {activeRun && ['pending', 'running'].includes(activeRun.status) && (
              <button onClick={handleStop} className="cyber-btn-secondary text-red-400">
                <Square className="h-3.5 w-3.5" />
                Stop Scan
              </button>
            )}
          </div>
        </div>

        {/* Execution Status & Logs */}
        <div className="cyber-card p-5 space-y-3 lg:col-span-5">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-foreground">Execution Status</h2>
            {activeRun && <StatusBadge status={activeRun.status} />}
          </div>
          {!activeRun ? (
            <div className="py-10 text-center text-xs text-muted">No external scan selected.</div>
          ) : (
            <>
              <div className="grid grid-cols-2 gap-2 text-xs">
                <div className="rounded bg-elevated/40 p-2">
                  <span className="text-muted block">Stage</span>
                  <strong>{activeRun.current_stage}</strong>
                </div>
                <div className="rounded bg-elevated/40 p-2">
                  <span className="text-muted block">Active Tool</span>
                  <strong className="font-mono">{activeRun.active_tool || 'None'}</strong>
                </div>
              </div>
              <div className="flex items-center gap-1.5 text-xs font-semibold text-muted">
                <Terminal className="h-3.5 w-3.5 text-emerald-400" />
                Execution Logs
              </div>
              <pre className="h-44 overflow-auto rounded-lg bg-[#04070e] p-3 font-mono text-[11px] text-emerald-300 whitespace-pre-wrap">
                {activeRun.log_output || 'Waiting for tool execution...'}
              </pre>
            </>
          )}
        </div>
      </div>

      {/* Scan Results */}
      {activeRun && (
        <div className="cyber-card p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-foreground">
              Scan Results ({activeRun.findings?.length ?? activeRun.findings_count})
            </h2>
            <div className="ml-auto mr-2 flex items-center gap-2">
              <ButtonLink to="/findings?source=external" variant="ghost" size="sm" leadingIcon={<ListFilter />}>
                Triage in Findings
              </ButtonLink>
              <ButtonLink to={`/reports?external_scan_id=${activeRun.id}`} variant="secondary" size="sm" leadingIcon={<FileText />}>
                Report
              </ButtonLink>
            </div>
            {history.length > 1 && (
              <select
                className="cyber-input w-48 py-1 text-xs"
                value={activeRun.id}
                onChange={(e) => api.getExternalScanRun(Number(e.target.value)).then(setActiveRun)}
              >
                {history.map((h) => (
                  <option key={h.id} value={h.id}>
                    Scan #{h.id} ({h.profile} — {h.status})
                  </option>
                ))}
              </select>
            )}
          </div>

          {activeRun.summary_text && (
            <p className="whitespace-pre-wrap border-l-2 border-line-strong pl-3 text-xs leading-relaxed text-muted">{activeRun.summary_text}</p>
          )}

          {!activeRun.findings || activeRun.findings.length === 0 ? (
            <div className="py-6 text-center text-xs text-muted">No findings recorded for this scan.</div>
          ) : (
            <div className="space-y-2.5">
              {activeRun.findings.map((f) => (
                <div key={f.id} className="rounded-lg border border-line bg-elevated/40 p-3 text-xs space-y-1.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <SeverityBadge severity={f.severity} />
                      <span className="font-semibold text-foreground">{f.title}</span>
                    </div>
                    <span className="font-mono text-[11px] text-muted">{f.source_tool}</span>
                  </div>
                  <div className="font-mono text-[11px] text-sky-300">{f.affected_asset}</div>
                  {f.evidence && <div className="text-muted">{f.evidence}</div>}
                  {f.recommendation && (
                    <div className="text-foreground/90">
                      <span className="font-semibold text-muted">Recommendation: </span>
                      {f.recommendation}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
