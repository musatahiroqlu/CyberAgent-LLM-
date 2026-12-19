import React, { useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { ArrowLeft, Play, RefreshCw, Save, ShieldCheck, ShieldOff } from 'lucide-react';
import { api } from '../services/api';
import type { ExternalTargetItem, PassiveReconRun } from '../types';
import { PageHeader, SeverityBadge, StatusBadge } from '../components/ui/Badges';

const AUTH_CONFIRM_TEXT =
  'I confirm that I own this target or have explicit authorization from its owner to perform security assessments within the configured scope.';

function splitList(val: string): string[] {
  return val
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

export function ExternalTargetDetailPage() {
  const { id } = useParams();
  const targetId = Number(id);
  const [target, setTarget] = useState<ExternalTargetItem | null>(null);
  const [authChecked, setAuthChecked] = useState(false);
  const [authNotes, setAuthNotes] = useState('');
  const [approvedHosts, setApprovedHosts] = useState('');
  const [approvedIps, setApprovedIps] = useState('');
  const [approvedPorts, setApprovedPorts] = useState('');
  const [approvedPaths, setApprovedPaths] = useState('');
  const [excludedHosts, setExcludedHosts] = useState('');
  const [excludedIps, setExcludedIps] = useState('');
  const [excludedPaths, setExcludedPaths] = useState('');
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [reconRun, setReconRun] = useState<PassiveReconRun | null>(null);
  const [reconHistory, setReconHistory] = useState<PassiveReconRun[]>([]);
  const [reconBusy, setReconBusy] = useState(false);
  const [reconTab, setReconTab] = useState<'dns' | 'subdomains' | 'tls' | 'http' | 'tech' | 'web'>('dns');

  const loadRecon = async () => {
    try {
      const [res, hist] = await Promise.all([
        api.getReconResults(targetId),
        api.getReconHistory(targetId),
      ]);
      setReconRun(res.run);
      setReconHistory(hist);
    } catch {
      // ignore if none
    }
  };

  const load = async () => {
    try {
      const t = await api.getExternalTarget(targetId);
      setTarget(t);
      setAuthNotes(t.authorization.authorization_notes || '');
      setApprovedHosts(t.scope.approved_hostnames.join('\n'));
      setApprovedIps(t.scope.approved_ips.join('\n'));
      setApprovedPorts(t.scope.approved_ports.join(', '));
      setApprovedPaths(t.scope.approved_paths.join('\n'));
      setExcludedHosts(t.scope.excluded_hostnames.join('\n'));
      setExcludedIps(t.scope.excluded_ips.join('\n'));
      setExcludedPaths(t.scope.excluded_paths.join('\n'));
    } catch (e: any) {
      setErr(e.message);
    }
  };

  useEffect(() => {
    load();
    loadRecon();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [targetId]);

  const handleStartRecon = async () => {
    setReconBusy(true);
    setErr(null);
    setMsg(null);
    try {
      const run = await api.startPassiveRecon(targetId);
      setReconRun(run);
      await loadRecon();
      setMsg(`Passive reconnaissance ${run.status} in ${run.duration_seconds ?? 0}s.`);
    } catch (e: any) {
      setErr(e.message);
    } finally {
      setReconBusy(false);
    }
  };

  const handleConfirmAuth = async () => {
    setErr(null);
    setMsg(null);
    try {
      await api.confirmExternalAuth(targetId, authChecked, authNotes);
      setMsg('Authorization confirmed.');
      await load();
    } catch (e: any) {
      setErr(e.message);
    }
  };

  const handleRevokeAuth = async () => {
    setErr(null);
    setMsg(null);
    try {
      await api.revokeExternalAuth(targetId, 'Revoked by user');
      setMsg('Authorization revoked.');
      await load();
    } catch (e: any) {
      setErr(e.message);
    }
  };

  const handleSaveScope = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(null);
    setMsg(null);
    try {
      const ports = splitList(approvedPorts).map((p) => Number(p));
      await api.updateExternalScope(targetId, {
        approved_hostnames: splitList(approvedHosts),
        approved_ips: splitList(approvedIps),
        approved_ports: ports,
        approved_paths: splitList(approvedPaths),
        excluded_hostnames: splitList(excludedHosts),
        excluded_ips: splitList(excludedIps),
        excluded_paths: splitList(excludedPaths),
      });
      setMsg('Scope configuration saved.');
      await load();
    } catch (e: any) {
      setErr(e.message);
    }
  };

  if (!target) {
    return <div className="py-12 text-center text-sm text-muted">Loading external target...</div>;
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title={target.name}
        subtitle={`Normalized: ${target.normalized_target} • Type: ${target.target_type.toUpperCase()}`}
        actions={
          <Link to="/external-targets" className="cyber-btn-secondary">
            <ArrowLeft className="h-4 w-4" />
            Back to Targets
          </Link>
        }
      />

      {err && <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-xs text-red-400">{err}</div>}
      {msg && <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs text-emerald-400">{msg}</div>}

      {/* Target Summary & Authorization */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="cyber-card p-5 space-y-2 text-xs">
          <h2 className="text-sm font-semibold text-foreground">Target Information</h2>
          <div><span className="text-muted">Original Input:</span> <code className="font-mono">{target.original_input}</code></div>
          <div><span className="text-muted">Normalized Target:</span> <code className="font-mono">{target.normalized_target}</code></div>
          <div><span className="text-muted">Type:</span> <span className="uppercase">{target.target_type}</span></div>
          <div><span className="text-muted">Registered:</span> {new Date(target.created_at).toLocaleString()}</div>
          <div><span className="text-muted">Description:</span> {target.description || '—'}</div>
        </div>

        <div className="cyber-card p-5 space-y-3 text-xs">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-foreground">Authorization Status</h2>
            <StatusBadge
              status={
                target.authorization.authorization_status === 'approved'
                  ? 'available'
                  : target.authorization.authorization_status === 'revoked'
                    ? 'failed'
                    : 'pending'
              }
            />
          </div>
          {target.authorization.confirmed_at && (
            <div className="text-muted">
              Confirmed at: {new Date(target.authorization.confirmed_at).toLocaleString()}
            </div>
          )}
          {target.authorization.authorization_status !== 'approved' ? (
            <>
              <label className="flex cursor-pointer items-start gap-2 rounded bg-elevated/40 p-2.5 text-foreground">
                <input
                  type="checkbox"
                  checked={authChecked}
                  onChange={(e) => setAuthChecked(e.target.checked)}
                  className="mt-0.5 accent-violet-600"
                />
                <span>{AUTH_CONFIRM_TEXT}</span>
              </label>
              <input
                className="cyber-input text-xs"
                placeholder="Authorization notes"
                value={authNotes}
                onChange={(e) => setAuthNotes(e.target.value)}
              />
              <button onClick={handleConfirmAuth} disabled={!authChecked} className="cyber-btn-primary text-xs">
                <ShieldCheck className="h-3.5 w-3.5" />
                Confirm Authorization
              </button>
            </>
          ) : (
            <button onClick={handleRevokeAuth} className="cyber-btn-secondary text-xs text-yellow-400">
              <ShieldOff className="h-3.5 w-3.5" />
              Revoke Authorization
            </button>
          )}
        </div>
      </div>

      {/* Scope Configuration */}
      <form id="scope" onSubmit={handleSaveScope} className="cyber-card p-5 space-y-4">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-sm font-semibold text-foreground">Assessment Scope Configuration</h2>
            <p className="text-xs text-muted">Exclusions always take priority over approved assets.</p>
          </div>
          <button type="submit" className="cyber-btn-primary text-xs">
            <Save className="h-3.5 w-3.5" />
            Save Scope
          </button>
        </div>

        {target.scope.warnings.length > 0 && (
          <div className="rounded-lg border border-yellow-500/30 bg-yellow-500/10 p-3 text-xs text-yellow-300">
            {target.scope.warnings.join(' ')}
          </div>
        )}

        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          <div>
            <label className="mb-1 block text-xs text-muted">Approved Hostnames (one per line)</label>
            <textarea className="cyber-input font-mono text-xs" rows={3} value={approvedHosts} onChange={(e) => setApprovedHosts(e.target.value)} />
          </div>
          <div>
            <label className="mb-1 block text-xs text-muted">Excluded Hostnames (one per line)</label>
            <textarea className="cyber-input font-mono text-xs" rows={3} value={excludedHosts} onChange={(e) => setExcludedHosts(e.target.value)} />
          </div>
          <div>
            <label className="mb-1 block text-xs text-muted">Approved Public IPs (one per line)</label>
            <textarea className="cyber-input font-mono text-xs" rows={3} value={approvedIps} onChange={(e) => setApprovedIps(e.target.value)} />
          </div>
          <div>
            <label className="mb-1 block text-xs text-muted">Excluded IPs (one per line)</label>
            <textarea className="cyber-input font-mono text-xs" rows={3} value={excludedIps} onChange={(e) => setExcludedIps(e.target.value)} />
          </div>
          <div>
            <label className="mb-1 block text-xs text-muted">Approved URL Paths (one per line, e.g. /app)</label>
            <textarea className="cyber-input font-mono text-xs" rows={2} value={approvedPaths} onChange={(e) => setApprovedPaths(e.target.value)} />
          </div>
          <div>
            <label className="mb-1 block text-xs text-muted">Excluded URL Paths (one per line, e.g. /admin)</label>
            <textarea className="cyber-input font-mono text-xs" rows={2} value={excludedPaths} onChange={(e) => setExcludedPaths(e.target.value)} />
          </div>
        </div>

        <div>
          <label className="mb-1 block text-xs text-muted">Approved Ports (comma-separated, e.g. 80, 443)</label>
          <input className="cyber-input font-mono text-xs" value={approvedPorts} onChange={(e) => setApprovedPorts(e.target.value)} />
        </div>
      </form>

      {/* Passive Reconnaissance (Stage 3) */}
      <div className="cyber-card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-foreground">Passive Reconnaissance</h2>
            <p className="text-xs text-muted">
              Read-only DNS, Certificate Transparency, TLS, HTTP headers, and public metadata.
              {reconRun?.completed_at && ` Last run: ${new Date(reconRun.completed_at).toLocaleString()}`}
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {reconHistory.length > 1 && (
              <select
                className="cyber-input w-44 py-1 text-xs"
                value={reconRun?.id || ''}
                onChange={(e) => {
                  const found = reconHistory.find((r) => r.id === Number(e.target.value));
                  if (found) setReconRun(found);
                }}
              >
                {reconHistory.map((r) => (
                  <option key={r.id} value={r.id}>
                    Run #{r.id} ({r.status})
                  </option>
                ))}
              </select>
            )}
            <button onClick={loadRecon} className="cyber-btn-secondary py-1.5 text-xs">
              <RefreshCw className="h-3.5 w-3.5" />
              Refresh
            </button>
            <button
              onClick={handleStartRecon}
              disabled={reconBusy || target.authorization.authorization_status !== 'approved'}
              className="cyber-btn-primary py-1.5 text-xs"
            >
              <Play className="h-3.5 w-3.5" />
              {reconBusy ? 'Running...' : 'Start Passive Reconnaissance'}
            </button>
          </div>
        </div>

        {!reconRun ? (
          <div className="rounded-lg bg-elevated/40 p-6 text-center text-xs text-muted">
            No passive reconnaissance runs yet. Approve authorization above and click Start Passive Reconnaissance.
          </div>
        ) : (
          <div className="space-y-4">
            <div className="flex flex-wrap gap-2 border-b border-line pb-2 text-xs">
              {(
                [
                  ['dns', 'DNS Records'],
                  ['subdomains', `Subdomains (${reconRun.subdomains?.length || 0})`],
                  ['tls', 'TLS / SSL'],
                  ['http', 'HTTP & Security Headers'],
                  ['tech', `Technologies (${reconRun.technologies?.length || 0})`],
                  ['web', 'Public Web Info'],
                ] as const
              ).map(([k, lbl]) => (
                <button
                  key={k}
                  type="button"
                  onClick={() => setReconTab(k)}
                  className={`rounded-md px-3 py-1.5 font-medium transition ${
                    reconTab === k ? 'bg-accent/20 text-violet-300' : 'text-muted hover:text-foreground'
                  }`}
                >
                  {lbl}
                </button>
              ))}
            </div>

            {reconTab === 'dns' && (
              <div className="grid grid-cols-1 gap-3 md:grid-cols-2 text-xs">
                {Object.entries(reconRun.dns?.records || {}).map(([rtype, vals]: [string, any]) => (
                  <div key={rtype} className="rounded-lg bg-elevated/40 p-3">
                    <div className="font-semibold text-foreground">{rtype}</div>
                    <div className="mt-1 font-mono text-[11px] text-muted">
                      {Array.isArray(vals) && vals.length > 0 ? vals.join(', ') : 'None'}
                    </div>
                  </div>
                ))}
              </div>
            )}

            {reconTab === 'subdomains' && (
              <div className="max-h-64 overflow-y-auto divide-y divide-line rounded-lg border border-line text-xs">
                {reconRun.subdomains.length === 0 ? (
                  <div className="p-4 text-center text-muted">No subdomains discovered.</div>
                ) : (
                  reconRun.subdomains.map((s) => (
                    <div key={s.subdomain} className="flex items-center justify-between px-3 py-2">
                      <span className="font-mono text-foreground">{s.subdomain}</span>
                      <span className="text-[11px] text-muted">{s.source} • unverified (not in scope)</span>
                    </div>
                  ))
                )}
              </div>
            )}

            {reconTab === 'tls' && (
              <div className="rounded-lg bg-elevated/40 p-4 text-xs space-y-1.5">
                {!reconRun.tls?.available ? (
                  <div className="text-muted">{reconRun.tls?.error || 'TLS info unavailable.'}</div>
                ) : (
                  <>
                    <div><span className="text-muted">Protocol:</span> {reconRun.tls.protocol_version}</div>
                    <div><span className="text-muted">Subject:</span> {reconRun.tls.subject}</div>
                    <div><span className="text-muted">Issuer:</span> {reconRun.tls.issuer}</div>
                    <div><span className="text-muted">Valid:</span> {reconRun.tls.not_before} → {reconRun.tls.not_after}</div>
                    {reconRun.tls.expiration_warning && (
                      <div className="text-yellow-400">{reconRun.tls.expiration_warning}</div>
                    )}
                    <div><span className="text-muted">SANs:</span> {(reconRun.tls.sans || []).join(', ') || 'None'}</div>
                  </>
                )}
              </div>
            )}

            {reconTab === 'http' && (
              <div className="space-y-3 text-xs">
                <div className="rounded-lg bg-elevated/40 p-3">
                  <span className="text-muted">Status:</span> <strong>{reconRun.http?.status_code ?? 'Unreachable'}</strong>
                  {reconRun.http?.server && <span className="ml-4 text-muted">Server: <strong className="text-foreground">{reconRun.http.server}</strong></span>}
                </div>
                <div className="space-y-1.5">
                  {(reconRun.http?.security_headers || []).map((sh: any) => (
                    <div key={sh.header} className="flex items-center justify-between rounded-lg bg-elevated/40 px-3 py-2">
                      <div>
                        <span className="font-mono font-medium text-foreground">{sh.header}</span>
                        <span className="ml-2 text-muted">{sh.present ? 'Present' : 'Missing'}</span>
                      </div>
                      <SeverityBadge severity={sh.severity} />
                    </div>
                  ))}
                </div>
              </div>
            )}

            {reconTab === 'tech' && (
              <div className="space-y-2 text-xs">
                {reconRun.technologies.length === 0 ? (
                  <div className="text-muted">No technologies fingerprinted.</div>
                ) : (
                  reconRun.technologies.map((t, i) => (
                    <div key={i} className="flex items-center justify-between rounded-lg bg-elevated/40 px-3 py-2">
                      <div>
                        <span className="font-semibold text-foreground">{t.name}</span>
                        <span className="ml-2 text-muted">({t.category}) — {t.evidence}</span>
                      </div>
                      <StatusBadge status={t.confidence === 'Confirmed' ? 'available' : 'pending'} />
                    </div>
                  ))
                )}
              </div>
            )}

            {reconTab === 'web' && (
              <div className="space-y-2 text-xs">
                {Object.entries(reconRun.public_web || {}).map(([k, v]: [string, any]) => (
                  <div key={k} className="rounded-lg bg-elevated/40 p-3">
                    <div className="flex items-center justify-between">
                      <span className="font-mono font-medium text-foreground">{k}</span>
                      <StatusBadge status={v.found ? 'available' : 'missing'} />
                    </div>
                    {v.preview && (
                      <pre className="mt-2 max-h-28 overflow-auto rounded bg-[#04070e] p-2 font-mono text-[11px] text-slate-300">
                        {v.preview}
                      </pre>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
