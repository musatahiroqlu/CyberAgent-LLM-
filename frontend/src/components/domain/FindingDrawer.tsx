import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowUpRight, Bot, Radar, ShieldCheck, Wrench } from 'lucide-react';
import { api } from '../../services/api';
import type { Finding, FindingAIAnalysisItem, VerificationResult } from '../../types';
import { readAiTriage } from '../../lib/aiAnalysis';
import { absoluteTime, errorMessage, externalRunCode, formatLocation, relativeTime, scanCode } from '../../lib/format';
import { codeOf, fromExternal, isExternal } from '../../lib/findingSource';
import {
  Badge,
  Button,
  ButtonLink,
  Callout,
  CodeBlock,
  Drawer,
  Select,
  SeverityBadge,
  Skeleton,
  StatusBadge,
  TabPanel,
  Tabs,
  ToolBadge,
  useToast,
} from '../ui';

export const FINDING_STATUSES = ['open', 'confirmed', 'in_remediation', 'fixed', 'false_positive', 'accepted_risk'] as const;

type TabId = 'overview' | 'evidence' | 'ai' | 'verify';

function Meta({ label, value }: { label: string; value: string | number | null | undefined }) {
  return (
    <div className="flex min-w-0 flex-col gap-1">
      <dt className="label-mono">{label}</dt>
      <dd className="truncate font-mono text-xs tabular text-fg">{value === null || value === undefined || value === '' ? '—' : value}</dd>
    </div>
  );
}

function Prose({ title, children }: { title: string; children: string | undefined }) {
  if (!children) return null;
  return (
    <section className="flex flex-col gap-1.5">
      <h3 className="label-mono">{title}</h3>
      <p className="whitespace-pre-wrap text-sm leading-relaxed text-fg-muted">{children}</p>
    </section>
  );
}

export interface FindingDrawerProps {
  finding: Finding | null;
  onClose: () => void;
  /** Called with the refreshed finding after any change. */
  onChanged: (f: Finding) => void;
}

export function FindingDrawer({ finding, onClose, onChanged }: FindingDrawerProps) {
  const { toast } = useToast();
  const [tab, setTab] = useState<TabId>('overview');
  const [verifications, setVerifications] = useState<VerificationResult[] | null>(null);
  const [aiHistory, setAiHistory] = useState<FindingAIAnalysisItem[]>([]);
  const [busy, setBusy] = useState<'analyze' | 'verify' | 'status' | null>(null);

  const id = finding?.id;
  const external = finding ? isExternal(finding) : false;
  useEffect(() => {
    if (id === undefined) return;
    setTab('overview');
    setVerifications(null);
    // External findings have no verification runs or AI history rows.
    if (external) {
      setVerifications([]);
      setAiHistory([]);
      return;
    }
    let alive = true;
    Promise.all([api.getVerifications(id), api.getFindingAIHistory(id)])
      .then(([v, h]) => {
        if (!alive) return;
        setVerifications(v);
        setAiHistory(h);
      })
      .catch(() => {
        if (!alive) return;
        setVerifications([]);
        setAiHistory([]);
      });
    return () => {
      alive = false;
    };
  }, [id, external]);

  if (!finding) return null;
  const ai = readAiTriage(finding.ai_analysis);

  const code = codeOf(finding);

  const refresh = async () => {
    const f = external ? fromExternal(await api.getExternalFinding(finding.id)) : await api.getFinding(finding.id);
    onChanged(f);
    return f;
  };

  const analyze = async () => {
    setBusy('analyze');
    try {
      if (external) {
        const f = fromExternal(await api.analyzeExternalFinding(finding.id));
        onChanged(f);
        setTab('ai');
        const t = readAiTriage(f.ai_analysis);
        if (t.analyzed) toast({ tone: 'success', title: 'AI triage complete', message: `${code} analysed${t.model ? ` with ${t.model}` : ''}.` });
        else toast({ tone: 'error', title: 'AI triage unavailable', message: t.error ?? 'The local model did not answer.' });
        return;
      }
      const res = await api.analyzeFindingAI(finding.id);
      await refresh();
      setAiHistory(await api.getFindingAIHistory(finding.id));
      setTab('ai');
      toast({ tone: 'success', title: 'AI triage complete', message: `${code} analysed with ${res.model_used}.` });
    } catch (e) {
      toast({ tone: 'error', title: 'AI triage failed', message: errorMessage(e) });
    } finally {
      setBusy(null);
    }
  };

  const verify = async () => {
    setBusy('verify');
    try {
      const res = await api.verifyFinding(finding.id);
      await refresh();
      setVerifications(await api.getVerifications(finding.id));
      setTab('verify');
      const fixed = /fixed/.test(res.status);
      toast({ tone: fixed ? 'success' : 'error', title: fixed ? 'Verified fixed' : 'Still present', message: `${res.tool_name}: ${res.status.replace(/_/g, ' ')}` });
    } catch (e) {
      toast({ tone: 'error', title: 'Verification failed', message: errorMessage(e) });
    } finally {
      setBusy(null);
    }
  };

  const setStatus = async (status: string) => {
    setBusy('status');
    try {
      const f = external ? fromExternal(await api.updateExternalFinding(finding.id, { status })) : await api.updateFinding(finding.id, { status });
      onChanged(f);
      toast({ message: `${code} → ${status.replace(/_/g, ' ')}` });
    } catch (e) {
      toast({ tone: 'error', title: 'Status not changed', message: errorMessage(e) });
    } finally {
      setBusy(null);
    }
  };

  return (
    <Drawer
      open
      modal={false}
      onClose={onClose}
      width="xl"
      eyebrow={
        <span className="flex flex-wrap items-center gap-2">
          {code}
          <span aria-hidden>·</span>
          {external ? (
            <Link to={`/external-targets/${finding.target_id ?? ''}`} className="inline-flex items-center gap-0.5 hover:text-fg">
              {externalRunCode(finding.scan_id)} <ArrowUpRight aria-hidden className="h-3 w-3" />
            </Link>
          ) : (
            <Link to={`/scans/${finding.scan_id}`} className="inline-flex items-center gap-0.5 hover:text-fg">
              {scanCode(finding.scan_id)} <ArrowUpRight aria-hidden className="h-3 w-3" />
            </Link>
          )}
          {finding.project_name && (
            <>
              <span aria-hidden>·</span>
              {finding.project_name}
            </>
          )}
        </span>
      }
      title={finding.title}
      footer={
        <>
          {external ? (
            <ButtonLink to="/external-scans" variant="secondary" size="sm" leadingIcon={<Radar />}>
              Re-scan target
            </ButtonLink>
          ) : (
            <>
              <ButtonLink to={`/remediation?finding_id=${finding.id}`} variant="primary" size="sm" leadingIcon={<Wrench />}>
                Remediate
              </ButtonLink>
              <Button variant="secondary" size="sm" leadingIcon={<ShieldCheck />} loading={busy === 'verify'} disabled={busy !== null} onClick={verify}>
                Verify
              </Button>
            </>
          )}
          <Button variant="ghost" size="sm" leadingIcon={<Bot />} loading={busy === 'analyze'} disabled={busy !== null} onClick={analyze}>
            {ai.analyzed ? 'Re-run AI triage' : 'AI triage'}
          </Button>
          <div className="ml-auto w-44">
            <label className="sr-only" htmlFor="finding-status">
              Finding status
            </label>
            <Select id="finding-status" value={finding.status} disabled={busy !== null} onChange={(e) => void setStatus(e.target.value)}>
              {FINDING_STATUSES.map((s) => (
                <option key={s} value={s}>
                  {s.replace(/_/g, ' ')}
                </option>
              ))}
            </Select>
          </div>
        </>
      }
    >
      <div className="flex flex-col gap-5">
        <div className="flex flex-wrap items-center gap-2">
          <SeverityBadge severity={finding.severity} />
          <StatusBadge status={finding.status} />
          {external && <Badge tone="outline">external</Badge>}
          {!external && finding.verification_status && finding.verification_status !== 'pending' && <StatusBadge status={finding.verification_status} />}
          <ToolBadge tool={finding.detection_tool} />
          {finding.occurrence_count > 1 && <Badge tone="outline">×{finding.occurrence_count} occurrences</Badge>}
          {finding.is_ai_hypothesis && <Badge tone="outline" className="border-dashed">hypothesis</Badge>}
        </div>

        <div className="rounded-sm border border-line bg-canvas px-3 py-2 font-mono text-xs text-fg">{formatLocation(finding.affected_location, finding.line_number)}</div>

        <dl className="grid grid-cols-3 gap-4 border-y border-dashed border-line-strong py-3 sm:grid-cols-6">
          <Meta label="cvss" value={finding.cvss_score} />
          <Meta label="cwe" value={finding.cwe_id} />
          <Meta label="owasp" value={finding.owasp_category?.split(' ')[0]} />
          <Meta label="confidence" value={finding.confidence} />
          <Meta label="priority" value={finding.priority_score !== null ? `${finding.priority_score}/100` : null} />
          <Meta label="rule" value={finding.rule_id} />
        </dl>

        <div>
          <Tabs<TabId>
            label="Finding detail"
            value={tab}
            onChange={setTab}
            items={[
              { id: 'overview', label: 'Overview' },
              { id: 'evidence', label: 'Evidence' },
              { id: 'ai', label: 'AI triage' },
              ...(external ? [] : [{ id: 'verify' as const, label: 'Verification', count: verifications?.length }]),
            ]}
          />
          <TabPanel id="overview" active={tab === 'overview'} className="flex flex-col gap-4 pt-4">
            <Prose title="Explanation">{finding.technical_explanation}</Prose>
            <Prose title="Potential impact">{finding.potential_impact}</Prose>
            <Prose title="Recommended remediation">{finding.recommended_remediation}</Prose>
            {external && (
              <Callout title="External finding">
                Reported by {finding.detection_tool} against {finding.target_value ?? finding.target_name ?? 'an authorized target'}. A fix is applied on the target itself; run a new external scan to confirm it is gone.
              </Callout>
            )}
            {finding.owasp_category && <Prose title="OWASP">{finding.owasp_category}</Prose>}
            <p className="font-mono text-2xs text-fg-subtle">
              first seen {absoluteTime(finding.created_at)} · updated {relativeTime(finding.updated_at)}
            </p>
          </TabPanel>
          <TabPanel id="evidence" active={tab === 'evidence'} className="pt-4">
            {finding.evidence ? (
              <CodeBlock code={finding.evidence} filename={finding.affected_location} startLine={finding.line_number ?? 1} highlightLine={finding.line_number} />
            ) : (
              <p className="font-mono text-xs text-fg-subtle">// the tool reported no evidence snippet</p>
            )}
            <p className="mt-2 font-mono text-2xs text-fg-subtle">Secrets are redacted by the backend before storage.</p>
          </TabPanel>
          <TabPanel id="ai" active={tab === 'ai'} className="flex flex-col gap-4 pt-4">
            {!ai.analyzed ? (
              <Callout title="Not analysed">
                {ai.error ? `Last attempt failed: ${ai.error}` : 'Run AI triage to get a local-model hypothesis on exploitability and false-positive likelihood.'}
              </Callout>
            ) : (
              <>
                <div className="flex flex-wrap items-center gap-2">
                  <Badge tone="outline" className="border-dashed">
                    hypothesis
                  </Badge>
                  {ai.verdict && <Badge tone={/false/i.test(ai.verdict) ? 'emerald' : /true/i.test(ai.verdict) ? 'crimson' : 'neutral'}>{ai.verdict}</Badge>}
                  {ai.verdictConfidence !== undefined && <span className="font-mono text-2xs text-fg-subtle">{Math.round(ai.verdictConfidence)}% confidence</span>}
                  {ai.model && <span className="ml-auto font-mono text-2xs text-fg-subtle">{ai.model}</span>}
                </div>
                <dl className="grid grid-cols-3 gap-4">
                  <Meta label="ai severity" value={ai.aiSeverity} />
                  <Meta label="ai priority" value={ai.priorityScore !== undefined ? `${Math.round(ai.priorityScore)}/100` : undefined} />
                  <Meta label="confidence" value={ai.confidence} />
                </dl>
                <Prose title="Summary">{ai.summary}</Prose>
                <Prose title="Exploitability">{ai.exploitability}</Prose>
                <Prose title="Root cause">{ai.rootCause}</Prose>
                <Prose title="Missing evidence">{ai.missingEvidence}</Prose>
                <Prose title="Suggested fix">{ai.recommendation}</Prose>
                {ai.steps.length > 0 && (
                  <section className="flex flex-col gap-1.5">
                    <h3 className="label-mono">Steps</h3>
                    <ol className="flex flex-col gap-1 text-sm text-fg-muted">
                      {ai.steps.map((s, i) => (
                        <li key={i} className="flex gap-2">
                          <span className="font-mono text-2xs text-fg-subtle tabular">{String(i + 1).padStart(2, '0')}</span>
                          {s}
                        </li>
                      ))}
                    </ol>
                  </section>
                )}
                {aiHistory.length > 1 && <p className="font-mono text-2xs text-fg-subtle">{aiHistory.length} analysis runs recorded</p>}
              </>
            )}
          </TabPanel>
          <TabPanel id="verify" active={tab === 'verify'} className="pt-4">
            {verifications === null ? (
              <Skeleton label="loading verification history" />
            ) : verifications.length === 0 ? (
              <p className="font-mono text-xs text-fg-subtle">// not verified yet. Verify re-runs {finding.detection_tool} against the current code.</p>
            ) : (
              <ol className="flex flex-col gap-2">
                {verifications.map((v) => (
                  <li key={v.id} className="rounded-sm border border-line bg-surface-1 p-3">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs text-fg">{v.tool_name}</span>
                      <span className="flex items-center gap-2">
                        <span className="font-mono text-2xs text-fg-subtle">{relativeTime(v.checked_at)}</span>
                        <StatusBadge status={v.status} />
                      </span>
                    </div>
                    {v.evidence && <p className="mt-1.5 text-xs text-fg-muted">{v.evidence}</p>}
                  </li>
                ))}
              </ol>
            )}
          </TabPanel>
        </div>
      </div>
    </Drawer>
  );
}
