import React, { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Check, RotateCcw, ShieldCheck, Sparkles, X } from 'lucide-react';
import { api } from '../services/api';
import type { Finding, RemediationProposal } from '../types';
import { PageHeader, SeverityBadge, StatusBadge } from '../components/ui/Badges';

export function RemediationPage() {
  const [searchParams] = useSearchParams();
  const [findings, setFindings] = useState<Finding[]>([]);
  const [proposals, setProposals] = useState<RemediationProposal[]>([]);
  const [selectedFindingId, setSelectedFindingId] = useState<number | ''>(
    searchParams.get('finding_id') ? Number(searchParams.get('finding_id')) : ''
  );
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const load = async () => {
    const [f, p] = await Promise.all([api.getFindings({}), api.getProposals()]);
    setFindings(f);
    setProposals(p);
  };

  useEffect(() => {
    load();
  }, []);

  const handlePropose = async () => {
    if (!selectedFindingId) return;
    setBusy(true);
    setErr(null);
    setMsg(null);
    try {
      await api.proposeRemediation(Number(selectedFindingId));
      setMsg('Remediation proposal generated. Review the diff before approving.');
      await load();
    } catch (e: any) {
      setErr(e.message);
    } finally {
      setBusy(false);
    }
  };

  const handleDecide = async (proposalId: number, approved: boolean) => {
    if (
      approved &&
      !window.confirm(
        'Approve and apply this code modification? CyberAgent will create a timestamped backup before writing the file.'
      )
    ) {
      return;
    }
    setBusy(true);
    setErr(null);
    try {
      await api.decideRemediation(proposalId, approved);
      setMsg(
        approved
          ? 'Backup created and patch applied. Run verification before marking the vulnerability fixed.'
          : 'Proposal rejected. No source code was modified.'
      );
      await load();
    } catch (e: any) {
      setErr(e.message);
    } finally {
      setBusy(false);
    }
  };

  const handleRollback = async (proposalId: number) => {
    if (!window.confirm('Restore the original file from backup?')) return;
    setBusy(true);
    try {
      await api.rollbackRemediation(proposalId);
      setMsg('Original file restored from backup.');
      await load();
    } catch (e: any) {
      setErr(e.message);
    } finally {
      setBusy(false);
    }
  };

  const handleVerify = async (findingId: number) => {
    setBusy(true);
    setErr(null);
    try {
      const vr = await api.verifyFinding(findingId);
      setMsg(`Verification scan result: ${vr.status} — ${vr.evidence}`);
      await load();
    } catch (e: any) {
      setErr(e.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div>
      <PageHeader
        title="AI-Assisted Remediation"
        subtitle="Inspect proposed patches as unified diffs. Source code is NEVER modified without explicit approval and automatic backup."
      />

      {err && <div className="mb-4 rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-xs text-red-400">{err}</div>}
      {msg && <div className="mb-4 rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs text-emerald-400">{msg}</div>}

      <div className="cyber-card mb-6 p-5">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
          <div className="flex-1">
            <label className="mb-1 block text-xs text-muted">Select Finding for AI Patch Proposal</label>
            <select
              className="cyber-input"
              value={selectedFindingId}
              onChange={(e) => setSelectedFindingId(e.target.value ? Number(e.target.value) : '')}
            >
              <option value="">Choose a finding...</option>
              {findings.map((f) => (
                <option key={f.id} value={f.id}>
                  #{f.id} [{f.severity}] {f.title} — {f.affected_location}
                </option>
              ))}
            </select>
          </div>
          <button
            onClick={handlePropose}
            disabled={busy || !selectedFindingId}
            className="cyber-btn-primary shrink-0"
          >
            <Sparkles className="h-4 w-4" />
            {busy ? 'Generating...' : 'Generate Proposal'}
          </button>
        </div>
      </div>

      <div className="space-y-4">
        {proposals.length === 0 ? (
          <div className="cyber-card p-10 text-center text-sm text-muted">
            No remediation proposals generated yet.
          </div>
        ) : (
          proposals.map((p) => {
            const linked = findings.find((f) => f.id === p.finding_id);
            return (
              <div key={p.id} className="cyber-card p-5">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <StatusBadge status={p.status} />
                      {linked && <SeverityBadge severity={linked.severity} />}
                      <span className="font-mono text-xs text-muted">{p.model_used || 'local model'}</span>
                    </div>
                    <h3 className="mt-2 text-base font-semibold text-foreground">
                      Proposal #{p.id} — {linked?.title || `Finding #${p.finding_id}`}
                    </h3>
                    <div className="mt-0.5 font-mono text-[11px] text-muted">{p.file_path}</div>
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {p.status === 'proposed' && (
                      <>
                        <button onClick={() => handleDecide(p.id, true)} disabled={busy} className="cyber-btn-primary text-xs">
                          <Check className="h-3.5 w-3.5" />
                          Approve, Backup & Apply
                        </button>
                        <button onClick={() => handleDecide(p.id, false)} disabled={busy} className="cyber-btn-secondary text-xs text-red-400">
                          <X className="h-3.5 w-3.5" />
                          Reject
                        </button>
                      </>
                    )}
                    {p.status === 'applied' && (
                      <>
                        <button onClick={() => handleVerify(p.finding_id)} disabled={busy} className="cyber-btn-primary text-xs">
                          <ShieldCheck className="h-3.5 w-3.5" />
                          Verify Fix
                        </button>
                        <button onClick={() => handleRollback(p.id)} disabled={busy} className="cyber-btn-secondary text-xs">
                          <RotateCcw className="h-3.5 w-3.5" />
                          Rollback
                        </button>
                      </>
                    )}
                  </div>
                </div>

                <p className="mt-3 text-xs text-foreground/90">{p.explanation}</p>
                {p.backup_path && (
                  <p className="mt-1 font-mono text-[11px] text-emerald-400">Backup saved: {p.backup_path}</p>
                )}

                <div className="mt-3 overflow-x-auto rounded-lg bg-[#04070e] p-3 font-mono text-xs">
                  {p.unified_diff.split('\n').map((line, i) => {
                    const color = line.startsWith('+') && !line.startsWith('+++')
                      ? 'text-emerald-400 bg-emerald-500/10'
                      : line.startsWith('-') && !line.startsWith('---')
                        ? 'text-red-400 bg-red-500/10'
                        : line.startsWith('@@')
                          ? 'text-violet-300'
                          : 'text-slate-300';
                    return (
                      <div key={i} className={`whitespace-pre px-2 ${color}`}>
                        {line || ' '}
                      </div>
                    );
                  })}
                </div>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
