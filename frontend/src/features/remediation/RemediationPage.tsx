import { useEffect, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { ArrowUpRight, Check, RotateCcw, ShieldCheck, Wand2, X } from 'lucide-react';
import { api } from '../../services/api';
import type { Finding, RemediationProposal, VerificationResult } from '../../types';
import { useAsync } from '../../lib/hooks/useAsync';
import { absoluteTime, errorMessage, findingCode, formatLocation, relativeTime } from '../../lib/format';
import { severityMeta } from '../../lib/severity';
import { cn } from '../../lib/cn';
import {
  Badge,
  Button,
  Callout,
  Checkbox,
  DiffViewer,
  EmptyState,
  ErrorState,
  Modal,
  PageHeader,
  Panel,
  SearchInput,
  SeverityDot,
  Skeleton,
  StatusBadge,
  reviewSummary,
  useToast,
  type HunkDecision,
} from '../../components/ui';

const ACTIONABLE = new Set(['open', 'confirmed', 'in_remediation']);

type Busy = 'propose' | 'apply' | 'reject' | 'rollback' | 'verify' | null;

function FindingPicker({ findings, value, onChange, proposalsBy }: { findings: Finding[]; value: number | null; onChange: (id: number) => void; proposalsBy: Map<number, number> }) {
  const [q, setQ] = useState('');
  const list = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return findings
      .filter((f) => !needle || `${f.title} ${f.affected_location} ${f.id}`.toLowerCase().includes(needle))
      .sort((a, b) => Number(ACTIONABLE.has(b.status)) - Number(ACTIONABLE.has(a.status)) || severityMeta(b.severity).rank - severityMeta(a.severity).rank)
      .slice(0, 200);
  }, [findings, q]);

  return (
    <div className="flex min-h-0 flex-col gap-2">
      <SearchInput value={q} onChange={setQ} label="Filter findings" placeholder="filter findings…" />
      <ul role="listbox" aria-label="Findings" className="min-h-0 flex-1 overflow-y-auto rounded-md border border-line bg-surface-1">
        {list.length === 0 && <li className="p-3 font-mono text-2xs text-fg-subtle">// no findings match</li>}
        {list.map((f) => {
          const on = f.id === value;
          const count = proposalsBy.get(f.id) ?? 0;
          return (
            <li key={f.id} role="option" aria-selected={on}>
              <button
                type="button"
                onClick={() => onChange(f.id)}
                className={cn(
                  'relative flex w-full items-start gap-2 border-b border-line px-3 py-2 text-left transition-colors duration-fast last:border-b-0',
                  on ? 'bg-surface-3' : 'hover:bg-surface-2',
                  !ACTIONABLE.has(f.status) && 'opacity-60'
                )}
              >
                {on && <span aria-hidden className="absolute inset-y-0 left-0 w-0.5 bg-crimson-bright" />}
                <SeverityDot severity={f.severity} size={10} labelled className="mt-1" />
                <span className="min-w-0 flex-1">
                  <span className="block truncate text-sm text-fg">{f.title}</span>
                  <span className="block truncate font-mono text-2xs text-fg-subtle">
                    {findingCode(f.id)} · {formatLocation(f.affected_location, f.line_number)}
                  </span>
                </span>
                {count > 0 && <span className="shrink-0 font-mono text-2xs text-fg-subtle">{count}p</span>}
              </button>
            </li>
          );
        })}
      </ul>
    </div>
  );
}

export function RemediationPage() {
  const { toast } = useToast();
  const [params, setParams] = useSearchParams();
  const findingId = params.get('finding_id') ? Number(params.get('finding_id')) : null;

  const base = useAsync(() => Promise.all([api.getFindings({}), api.getProposals()]), []);
  const findings = base.data?.[0] ?? [];
  const proposals = base.data?.[1] ?? [];

  const [proposalId, setProposalId] = useState<number | null>(null);
  const [decisions, setDecisions] = useState<Partial<Record<number, HunkDecision>>>({});
  const [reviewed, setReviewed] = useState(false);
  const [confirm, setConfirm] = useState<'apply' | 'rollback' | null>(null);
  const [busy, setBusy] = useState<Busy>(null);
  const [verification, setVerification] = useState<VerificationResult | null>(null);

  const finding = findings.find((f) => f.id === findingId) ?? null;
  const forFinding = useMemo(() => proposals.filter((p) => p.finding_id === findingId).sort((a, b) => b.id - a.id), [proposals, findingId]);
  const proposal: RemediationProposal | null = forFinding.find((p) => p.id === proposalId) ?? forFinding[0] ?? null;
  const proposalsBy = useMemo(() => {
    const m = new Map<number, number>();
    proposals.forEach((p) => m.set(p.finding_id, (m.get(p.finding_id) ?? 0) + 1));
    return m;
  }, [proposals]);

  // Reset review state whenever the proposal on screen changes.
  useEffect(() => {
    setDecisions({});
    setReviewed(false);
    setVerification(null);
  }, [proposal?.id]);

  const selectFinding = (id: number) => {
    setProposalId(null);
    setParams({ finding_id: String(id) }, { replace: true });
  };

  const act = async (kind: Exclude<Busy, null>, fn: () => Promise<void>) => {
    setBusy(kind);
    try {
      await fn();
    } catch (e) {
      toast({ tone: 'error', title: `${kind} failed`, message: errorMessage(e) });
    } finally {
      setBusy(null);
    }
  };

  const propose = () =>
    act('propose', async () => {
      if (!finding) return;
      const p = await api.proposeRemediation(finding.id);
      await base.reload();
      setProposalId(p.id);
      toast({ tone: 'success', title: 'Proposal ready', message: 'Review every hunk before applying.' });
    });

  const apply = () =>
    act('apply', async () => {
      if (!proposal) return;
      const p = await api.decideRemediation(proposal.id, true);
      setConfirm(null);
      await base.reload();
      toast({ tone: 'success', title: 'Patch applied', message: p.backup_path ? `Backup: ${p.backup_path}` : 'Backup created before writing.' });
    });

  const reject = () =>
    act('reject', async () => {
      if (!proposal) return;
      const rejectedHunks = Object.entries(decisions).filter(([, d]) => d === 'reject').map(([h]) => Number(h) + 1);
      await api.decideRemediation(proposal.id, false, rejectedHunks.length ? `Rejected hunks: ${rejectedHunks.join(', ')}` : '');
      await base.reload();
      toast({ message: 'Proposal rejected. No file was modified.' });
    });

  const rollback = () =>
    act('rollback', async () => {
      if (!proposal) return;
      await api.rollbackRemediation(proposal.id);
      setConfirm(null);
      await base.reload();
      toast({ tone: 'success', message: 'Original file restored from backup.' });
    });

  const verify = () =>
    act('verify', async () => {
      if (!finding) return;
      const v = await api.verifyFinding(finding.id);
      setVerification(v);
      await base.reload();
    });

  const review = proposal ? reviewSummary(proposal.unified_diff, decisions) : null;
  const isProposed = proposal?.status === 'proposed';
  const isApplied = proposal?.status === 'applied';
  const verifiedFixed = verification ? /fixed/.test(verification.status) : false;

  const header = (
    <PageHeader
      eyebrow="analysis // remediation"
      title="Remediation"
      description="Proposed patches are diffs. Nothing is written to disk without your approval, and a backup is taken first."
    />
  );

  if (base.loading) {
    return (
      <>
        {header}
        <Skeleton label="loading findings and proposals" lines={5} />
      </>
    );
  }
  if (!base.data) {
    return (
      <>
        {header}
        <ErrorState message={`${base.error ?? 'No data'}. Is the backend running?`} onRetry={() => void base.reload()} />
      </>
    );
  }

  return (
    <div className="flex flex-col gap-6">
      {header}
      {findings.length === 0 ? (
        <EmptyState code="0 FINDINGS" title="Nothing to remediate" description="Run a scan first; remediation starts from a finding." />
      ) : (
        <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
          <Panel eyebrow={`${findings.length} findings`} title="Select finding" className="xl:col-span-4 xl:h-[calc(100vh-220px)]" bodyClassName="flex min-h-0 flex-col">
            <FindingPicker findings={findings} value={findingId} onChange={selectFinding} proposalsBy={proposalsBy} />
          </Panel>

          <div className="flex min-w-0 flex-col gap-6 xl:col-span-8">
            {!finding ? (
              <EmptyState code="STEP 1" title="Pick a finding" description="Choose a finding on the left. The local model proposes a minimal patch as a unified diff." />
            ) : (
              <>
                <Panel
                  eyebrow={
                    <span className="flex items-center gap-2">
                      {findingCode(finding.id)} · {finding.detection_tool}
                    </span>
                  }
                  title={finding.title}
                  actions={
                    <Link to={`/findings?id=${finding.id}`} className="inline-flex items-center gap-1 font-mono text-2xs uppercase tracking-wider text-fg-subtle hover:text-fg">
                      detail <ArrowUpRight aria-hidden className="h-3 w-3" />
                    </Link>
                  }
                  bodyClassName="flex flex-wrap items-center gap-3"
                >
                  <span className="font-mono text-xs text-fg">{formatLocation(finding.affected_location, finding.line_number)}</span>
                  <StatusBadge status={finding.status} />
                  <div className="ml-auto flex items-center gap-2">
                    {forFinding.length > 1 && (
                      <label className="flex items-center gap-2 font-mono text-2xs text-fg-subtle">
                        proposal
                        <select
                          className="h-7 rounded-sm border border-line-strong bg-surface-1 px-1.5 font-mono text-2xs text-fg"
                          value={proposal?.id ?? ''}
                          onChange={(e) => setProposalId(Number(e.target.value))}
                        >
                          {forFinding.map((p) => (
                            <option key={p.id} value={p.id}>
                              #{p.id} · {p.status} · {relativeTime(p.created_at)}
                            </option>
                          ))}
                        </select>
                      </label>
                    )}
                    <Button variant={proposal ? 'secondary' : 'primary'} leadingIcon={<Wand2 />} loading={busy === 'propose'} disabled={busy !== null} onClick={propose}>
                      {proposal ? 'New proposal' : 'Generate proposal'}
                    </Button>
                  </div>
                </Panel>

                {!proposal ? (
                  <EmptyState code="0 PROPOSALS" title="No proposal yet" description="Generate one. The model sees the redacted evidence and the affected file only." />
                ) : (
                  <Panel
                    eyebrow={`proposal #${proposal.id} · ${proposal.model_used ?? 'model'} · ${relativeTime(proposal.created_at)}`}
                    title={<span className="normal-case">{proposal.file_path}</span>}
                    actions={<StatusBadge status={proposal.status} />}
                    bodyClassName="flex flex-col gap-4"
                  >
                    {proposal.explanation && (
                      <div className="flex flex-col gap-1.5">
                        <div className="flex items-center gap-2">
                          <span className="label-mono">rationale</span>
                          <Badge tone="outline" className="border-dashed">
                            hypothesis
                          </Badge>
                        </div>
                        <p className="whitespace-pre-wrap text-sm leading-relaxed text-fg-muted">{proposal.explanation}</p>
                      </div>
                    )}

                    <DiffViewer
                      diff={proposal.unified_diff}
                      filename={proposal.file_path}
                      defaultMode="split"
                      review={isProposed ? { decisions, onDecide: (h, d) => setDecisions((prev) => ({ ...prev, [h]: d })) } : undefined}
                    />

                    {isProposed && review && (
                      <>
                        <div className="flex flex-wrap items-center gap-3 font-mono text-2xs tabular text-fg-subtle">
                          <span>
                            {review.accepted}/{review.total} hunks accepted
                          </span>
                          {review.rejected > 0 && <span className="text-crimson-fg">{review.rejected} rejected → reject the proposal or generate a new one</span>}
                        </div>
                        <Callout tone="risk" title="Writes to disk">
                          Approving edits <span className="font-mono text-fg">{proposal.file_path}</span>. A timestamped backup goes to <span className="font-mono text-fg">agent_workspace/backups/</span> first, and you can roll back afterwards.
                        </Callout>
                        <div className={cn('rounded-md border p-3', reviewed ? 'border-emerald-bright/60' : 'border-dashed border-line-strong')}>
                          <Checkbox checked={reviewed} onChange={(e) => setReviewed(e.target.checked)} label="I reviewed the whole diff and want this change applied." />
                        </div>
                        <div className="flex flex-wrap gap-2">
                          <Button
                            variant="primary"
                            leadingIcon={<Check />}
                            disabled={!reviewed || !review.allAccepted || busy !== null}
                            title={!review.allAccepted ? 'Accept every hunk first' : !reviewed ? 'Confirm the review first' : undefined}
                            onClick={() => setConfirm('apply')}
                          >
                            Approve & apply
                          </Button>
                          <Button variant="danger" leadingIcon={<X />} loading={busy === 'reject'} disabled={busy !== null} onClick={reject}>
                            Reject proposal
                          </Button>
                        </div>
                      </>
                    )}

                    {isApplied && (
                      <>
                        <dl className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                          <div>
                            <dt className="label-mono">applied</dt>
                            <dd className="mt-0.5 font-mono text-xs text-fg">{absoluteTime(proposal.applied_at)}</dd>
                          </div>
                          <div className="sm:col-span-2">
                            <dt className="label-mono">backup</dt>
                            <dd className="mt-0.5 truncate font-mono text-xs text-fg" title={proposal.backup_path ?? ''}>
                              {proposal.backup_path ?? '—'}
                            </dd>
                          </div>
                        </dl>
                        <div className="flex flex-wrap gap-2">
                          <Button variant="secondary" leadingIcon={<ShieldCheck />} loading={busy === 'verify'} disabled={busy !== null} onClick={verify}>
                            Verify fix
                          </Button>
                          <Button variant="ghost" leadingIcon={<RotateCcw />} disabled={busy !== null || !proposal.backup_path} onClick={() => setConfirm('rollback')}>
                            Roll back
                          </Button>
                        </div>
                        <p className="font-mono text-2xs text-fg-subtle">Verify re-runs {finding.detection_tool} on the patched file. The finding is only marked fixed if it no longer reproduces.</p>
                      </>
                    )}

                    {verification && (
                      <Callout tone={verifiedFixed ? 'safe' : 'risk'} title={verifiedFixed ? 'Verified: no longer detected' : 'Still present'}>
                        <span className="font-mono text-xs">
                          {verification.tool_name} · {verification.status.replace(/_/g, ' ')}
                        </span>
                        {verification.evidence && <span className="mt-1 block">{verification.evidence}</span>}
                      </Callout>
                    )}

                    {!isProposed && !isApplied && (
                      <p className="font-mono text-2xs text-fg-subtle">This proposal is {proposal.status.replace(/_/g, ' ')}. Generate a new one to try again.</p>
                    )}
                  </Panel>
                )}
              </>
            )}
          </div>
        </div>
      )}

      <Modal
        open={confirm === 'apply'}
        onClose={() => setConfirm(null)}
        tone="danger"
        eyebrow="confirm // write to disk"
        title="Apply this patch?"
        description={`${proposal?.file_path ?? ''} will be modified after a backup is written.`}
        footer={
          <>
            <Button variant="ghost" onClick={() => setConfirm(null)}>
              Cancel
            </Button>
            <Button variant="primary" loading={busy === 'apply'} onClick={apply}>
              Back up & apply
            </Button>
          </>
        }
      >
        <p className="text-sm text-fg-muted">You can roll back from this page afterwards. Run Verify once applied before treating the finding as fixed.</p>
      </Modal>

      <Modal
        open={confirm === 'rollback'}
        onClose={() => setConfirm(null)}
        tone="danger"
        size="sm"
        eyebrow="confirm // restore"
        title="Roll back this patch?"
        description="The file is restored from the backup taken before the patch."
        footer={
          <>
            <Button variant="ghost" onClick={() => setConfirm(null)}>
              Cancel
            </Button>
            <Button variant="primary" loading={busy === 'rollback'} onClick={rollback}>
              Restore backup
            </Button>
          </>
        }
      >
        <p className="truncate font-mono text-xs text-fg-muted">{proposal?.backup_path}</p>
      </Modal>
    </div>
  );
}
