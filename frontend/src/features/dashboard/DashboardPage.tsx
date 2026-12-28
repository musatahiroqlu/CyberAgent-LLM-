import { useCallback, useMemo } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { ArrowRight, Play, RefreshCw } from 'lucide-react';
import { api } from '../../services/api';
import type { DashboardData, Finding, Scan } from '../../types';
import { useAsync } from '../../lib/hooks/useAsync';
import { externalRunCode, formatDuration, formatLocation, parseDate, relativeTime, scanCode } from '../../lib/format';
import { codeOf, findingHref, findingKey, fromExternal } from '../../lib/findingSource';
import { isExternalRunFinished, loadExternalRuns, type ExternalRunWithTarget } from '../../lib/externalRuns';
import { isScanFinished } from '../../lib/scanPipeline';
import { statusTone } from '../../lib/status';
import {
  ButtonLink,
  EmptyState,
  ErrorState,
  IconButton,
  PageHeader,
  Panel,
  SeverityDot,
  Skeleton,
  StatusBadge,
  StatusDot,
  Table,
  type Column,
} from '../../components/ui';
import { KpiCard } from '../../components/domain/KpiCard';
import { SeverityChart } from '../../components/domain/SeverityChart';
import { ActiveScanCard } from '../../components/domain/ActiveScanCard';

const SERIES_LEN = 10;

interface Series {
  scansPerDay: number[];
  scansDelta: number | null;
  openPerScan: number[];
  critHighPerScan: number[];
  durations: number[];
}

const byCreated = (a: Scan, b: Scan) => (parseDate(a.created_at)?.getTime() ?? 0) - (parseDate(b.created_at)?.getTime() ?? 0);
const lastDelta = (s: number[]) => (s.length >= 2 ? s[s.length - 1] - s[s.length - 2] : null);

/** One finished assessment on the shared timeline: a local scan or an external scan run. */
interface Assessment {
  at: number;
  findings: number;
  critHigh: number;
  duration: number | null;
  code: string;
  href: string;
}

function timeline(scans: Scan[], findings: Finding[], runs: ExternalRunWithTarget[]): Assessment[] {
  const critHigh = new Map<number, number>();
  for (const f of findings) {
    if (f.severity === 'Critical' || f.severity === 'High') critHigh.set(f.scan_id, (critHigh.get(f.scan_id) ?? 0) + 1);
  }
  const local: Assessment[] = scans.filter(isScanFinished).map((s) => ({
    at: parseDate(s.created_at)?.getTime() ?? 0,
    findings: s.findings_count,
    critHigh: critHigh.get(s.id) ?? 0,
    duration: s.duration_seconds,
    code: scanCode(s.id),
    href: `/scans/${s.id}`,
  }));
  const external: Assessment[] = runs.filter(isExternalRunFinished).map((r) => ({
    at: parseDate(r.created_at)?.getTime() ?? 0,
    findings: r.findings_count,
    critHigh: (r.severity_counts?.Critical ?? 0) + (r.severity_counts?.High ?? 0),
    duration: r.duration_seconds,
    code: externalRunCode(r.id),
    href: '/external-scans',
  }));
  return [...local, ...external].sort((a, b) => a.at - b.at);
}

/** Trend series from local scans (/scans, /findings) and external scan runs, on one timeline. */
function buildSeries(scans: Scan[], findings: Finding[], runs: ExternalRunWithTarget[]): Series {
  const finished = timeline(scans, findings, runs).slice(-SERIES_LEN);

  const day = 86_400_000;
  const today = new Date();
  today.setHours(0, 0, 0, 0);
  const perDay = Array.from({ length: 14 }, () => 0);
  const starts = [...scans.map((s) => s.created_at), ...runs.map((r) => r.created_at)];
  for (const created of starts) {
    const t = parseDate(created)?.getTime();
    if (t === undefined) continue;
    const idx = 13 - Math.floor((today.getTime() + day - t) / day);
    if (idx >= 0 && idx < 14) perDay[idx] += 1;
  }
  const last7 = perDay.slice(7).reduce((a, b) => a + b, 0);
  const prev7 = perDay.slice(0, 7).reduce((a, b) => a + b, 0);

  return {
    scansPerDay: perDay,
    scansDelta: starts.length ? last7 - prev7 : null,
    openPerScan: finished.map((a) => a.findings),
    critHighPerScan: finished.map((a) => a.critHigh),
    durations: finished.filter((a) => a.duration !== null).map((a) => Math.round(a.duration ?? 0)),
  };
}

/** A row of the "Recent scans" table: a local scan or an external scan run. */
interface RecentRow {
  key: string;
  code: string;
  name: string;
  target: string;
  status: string;
  findings: number;
  duration: number | null;
  at: string | null;
  href: string;
}

const RECENT_LEN = 6;

function recentRows(scans: Scan[], runs: ExternalRunWithTarget[]): RecentRow[] {
  const local: RecentRow[] = scans.map((s) => ({
    key: `s${s.id}`,
    code: scanCode(s.id),
    name: s.project_name ?? `Project ${s.project_id}`,
    target: s.target_display,
    status: s.status,
    findings: s.findings_count,
    duration: s.duration_seconds,
    at: s.started_at ?? s.created_at,
    href: `/scans/${s.id}`,
  }));
  const external: RecentRow[] = runs.map((r) => ({
    key: `x${r.id}`,
    code: externalRunCode(r.id),
    name: `${r.target_name} · external`,
    target: r.profile,
    status: r.status,
    findings: r.findings_count,
    duration: r.duration_seconds,
    at: r.started_at ?? r.created_at,
    href: '/external-scans',
  }));
  const time = (row: RecentRow) => parseDate(row.at)?.getTime() ?? 0;
  return [...local, ...external].sort((a, b) => time(b) - time(a)).slice(0, RECENT_LEN);
}

const SCAN_COLUMNS: Column<RecentRow>[] = [
  { key: 'id', header: 'Scan', width: 'w-28', mono: true, cell: (r) => <span className="text-fg">{r.code}</span>, sortValue: (r) => r.code },
  {
    key: 'project',
    header: 'Project / target',
    cell: (r) => (
      <div className="min-w-0 max-w-[240px]">
        <div className="truncate text-fg">{r.name}</div>
        <div className="truncate font-mono text-2xs text-fg-subtle">{r.target}</div>
      </div>
    ),
    sortValue: (r) => r.name,
  },
  { key: 'status', header: 'Status', width: 'w-32', cell: (r) => <StatusBadge status={r.status} />, sortValue: (r) => r.status },
  { key: 'findings', header: 'Findings', width: 'w-24', align: 'right', mono: true, cell: (r) => r.findings, sortValue: (r) => r.findings },
  { key: 'duration', header: 'Duration', width: 'w-24', align: 'right', mono: true, cell: (r) => <span className="text-fg-muted">{formatDuration(r.duration)}</span>, sortValue: (r) => r.duration ?? -1 },
  { key: 'started', header: 'Started', width: 'w-24', align: 'right', mono: true, cell: (r) => <span className="text-fg-subtle">{relativeTime(r.at)}</span>, sortValue: (r) => parseDate(r.at)?.getTime() ?? 0 },
];

function LatestFindings({ findings }: { findings: Finding[] }) {
  if (findings.length === 0) {
    return <EmptyState code="0 FINDINGS" title="Nothing recorded yet" description="Findings appear here as soon as a scan normalises tool output." className="py-8" />;
  }
  return (
    <ul className="-mx-4 -my-2 divide-y divide-line">
      {findings.slice(0, 7).map((f) => (
        <li key={findingKey(f)}>
          <Link to={findingHref(f)} className="group relative flex items-start gap-3 px-4 py-2.5 hover:bg-surface-3/60">
            <span aria-hidden className="absolute inset-y-0 left-0 w-0.5 bg-crimson-bright opacity-0 transition-opacity duration-fast group-hover:opacity-100" />
            <SeverityDot severity={f.severity} size={10} labelled className="mt-1" />
            <div className="min-w-0 flex-1">
              <div className="truncate text-sm text-fg">{f.title}</div>
              <div className="truncate font-mono text-2xs text-fg-subtle">{formatLocation(f.affected_location, f.line_number)}</div>
            </div>
            <span className="shrink-0 font-mono text-2xs text-fg-subtle">{codeOf(f)}</span>
          </Link>
        </li>
      ))}
    </ul>
  );
}

function Readiness({ data }: { data: DashboardData }) {
  const o = data.ollama;
  const ollamaTone = !o.connected ? 'risk' : o.model_available ? 'ok' : 'warn';
  const installed = data.tools.filter((t) => t.installed).length;
  return (
    <div className="flex flex-col gap-4">
      <div>
        <div className="flex items-center justify-between">
          <span className="label-mono">local model</span>
          <span className="flex items-center gap-2 font-mono text-2xs uppercase tracking-wider text-fg-muted">
            <StatusDot tone={ollamaTone} />
            {!o.connected ? 'offline' : o.model_available ? 'ready' : 'model missing'}
          </span>
        </div>
        <div className="mt-1.5 truncate rounded-sm border border-line bg-canvas px-2 py-1.5 font-mono text-2xs text-fg">{o.configured_model || '—'}</div>
        {o.error && <p className="mt-1.5 font-mono text-2xs text-crimson-fg">! {o.error}</p>}
      </div>
      <div>
        <div className="mb-1.5 flex items-center justify-between">
          <span className="label-mono">tool inventory</span>
          <span className="tabular font-mono text-2xs text-fg-subtle">
            {installed}/{data.tools.length} available
          </span>
        </div>
        <ul className="flex flex-col">
          {data.tools.map((t) => (
            <li key={t.name} className="flex items-center justify-between gap-2 border-b border-dashed border-line py-1.5 last:border-b-0">
              <span className="flex min-w-0 items-center gap-2">
                <StatusDot tone={t.installed ? 'ok' : statusTone(t.status) === 'risk' ? 'risk' : 'idle'} />
                <span className="truncate font-mono text-xs text-fg">{t.name}</span>
              </span>
              <span className="truncate font-mono text-2xs text-fg-subtle">{t.installed ? t.version ?? 'installed' : t.status.replace(/_/g, ' ')}</span>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}

export function DashboardPage() {
  const navigate = useNavigate();
  const main = useAsync(() => Promise.all([api.getDashboard(), api.getAIOverview().catch(() => null)]), []);
  const history = useAsync(
    () => Promise.all([api.getScans(), api.getFindings({}), loadExternalRuns().catch(() => [] as ExternalRunWithTarget[])]),
    []
  );

  const data = main.data?.[0] ?? null;
  const ai = main.data?.[1] ?? null;
  const series = useMemo(() => (history.data ? buildSeries(history.data[0], history.data[1], history.data[2]) : null), [history.data]);

  const reloadAll = useCallback(() => {
    void main.reload();
    void history.reload();
  }, [main, history]);

  const header = (
    <PageHeader
      eyebrow="operations // dashboard"
      title="Dashboard"
      description="Security posture across local projects and external targets, from the scan database."
      actions={
        <>
          <IconButton label="Refresh dashboard" variant="ghost" icon={<RefreshCw className={main.refreshing ? 'animate-spin' : undefined} />} onClick={reloadAll} />
          <ButtonLink to="/scans/new" variant="primary" leadingIcon={<Play />}>
            New scan
          </ButtonLink>
        </>
      }
    />
  );

  if (main.loading) {
    return (
      <>
        {header}
        <Skeleton label="loading dashboard" lines={4} />
      </>
    );
  }

  if (!data) {
    return (
      <>
        {header}
        <ErrorState message={`${main.error ?? 'No data'}. Is the backend running? Start it with start_backend.bat.`} onRetry={reloadAll} />
      </>
    );
  }

  const m = data.metrics;
  const critHigh = m.critical + m.high;
  const fallbackScan = [...data.recent_scans].sort(byCreated).filter(isScanFinished).pop();
  const latestFinished: Assessment | undefined = history.data
    ? timeline(history.data[0], history.data[1], history.data[2]).pop()
    : fallbackScan && { at: 0, findings: fallbackScan.findings_count, critHigh: 0, duration: fallbackScan.duration_seconds, code: scanCode(fallbackScan.id), href: `/scans/${fallbackScan.id}` };
  const firstRun = m.total_scans === 0;
  const externalOpen = m.external_open_findings ?? 0;
  const recent = recentRows(history.data ? history.data[0] : data.recent_scans, history.data?.[2] ?? []);
  const latest = [...data.latest_findings, ...(data.latest_external_findings ?? []).map(fromExternal)]
    .sort((a, b) => (parseDate(b.created_at)?.getTime() ?? 0) - (parseDate(a.created_at)?.getTime() ?? 0));

  return (
    <div className="flex flex-col gap-6">
      {header}

      {main.error && (
        <p role="status" className="-mt-3 font-mono text-2xs text-crimson-fg">
          ! refresh failed: {main.error}. Showing the last loaded data.
        </p>
      )}

      <section aria-label="Key metrics" className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <KpiCard
          label="Total scans"
          value={m.total_scans}
          series={series?.scansPerDay ?? []}
          seriesLabel="Scans per day, last 14 days"
          tone="neutral"
          delta={series?.scansDelta}
          goodWhen="none"
          footnote={m.external_scans ? `${m.local_scans ?? 0} local · ${m.external_scans} external` : 'last 7d vs prior 7d'}
          to="/history"
        />
        <KpiCard
          label="Open findings"
          value={m.open_findings}
          series={series?.openPerScan ?? []}
          seriesLabel="Findings per scan, last 10 local and external scans"
          tone="emerald"
          delta={series ? lastDelta(series.openPerScan) : null}
          goodWhen="down"
          footnote={externalOpen ? `${externalOpen} external · of ${m.total_findings} total` : `of ${m.total_findings} total`}
          to="/findings?status=open"
        />
        <KpiCard
          label="Critical / high"
          value={critHigh}
          series={series?.critHighPerScan ?? []}
          seriesLabel="Critical and high findings per scan, last 10 local and external scans"
          tone="crimson"
          delta={series ? lastDelta(series.critHighPerScan) : null}
          goodWhen="down"
          footnote={`crit ${m.critical} · high ${m.high}`}
          to="/findings?severity=Critical,High"
          alert={m.critical > 0}
        />
        <KpiCard
          label="Last scan duration"
          value={formatDuration(latestFinished?.duration)}
          series={series?.durations ?? []}
          seriesLabel="Scan duration in seconds, last 10 local and external scans"
          tone="neutral"
          delta={series ? lastDelta(series.durations) : null}
          deltaSuffix="s"
          goodWhen="down"
          footnote={latestFinished ? latestFinished.code : 'no finished scan'}
          to={latestFinished?.href}
        />
      </section>

      {firstRun ? (
        <EmptyState
          code="0 SCANS // FIRST RUN"
          title="No assessments yet"
          description="Pick a workspace project, choose tools, review the plan and approve. Results land here."
          action={
            <>
              <ButtonLink to="/scans/new" variant="primary" leadingIcon={<Play />}>
                Start first scan
              </ButtonLink>
              <ButtonLink to="/projects" variant="secondary">
                Add a project
              </ButtonLink>
            </>
          }
        />
      ) : (
        <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
          <div className="xl:col-span-7">
            {data.active_scan_id !== null ? (
              <ActiveScanCard scanId={data.active_scan_id} onFinished={reloadAll} />
            ) : (
              <Panel eyebrow="live" title="Active scan" className="h-full" bodyClassName="flex">
                <EmptyState
                  code="IDLE"
                  title="No scan running"
                  description="One assessment runs at a time. The live pipeline and log tail appear here while it runs."
                  action={
                    <ButtonLink to="/scans/new" variant="secondary" size="sm" leadingIcon={<Play />}>
                      New scan
                    </ButtonLink>
                  }
                  className="w-full border-0 bg-none py-8"
                />
              </Panel>
            )}
          </div>
          <Panel
            eyebrow={m.posture_score !== null ? `posture ${m.posture_score}/100` : 'posture —'}
            title="Open findings by severity"
            className="xl:col-span-5"
            actions={
              <Link to="/findings" className="inline-flex items-center gap-1 font-mono text-2xs uppercase tracking-wider text-fg-subtle hover:text-fg">
                findings <ArrowRight aria-hidden className="h-3 w-3" />
              </Link>
            }
          >
            <SeverityChart distribution={data.severity_distribution} />
          </Panel>
        </div>
      )}

      {!firstRun && (
        <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
          <Panel
            eyebrow={`${recent.length} most recent`}
            title="Recent scans"
            flush
            className="xl:col-span-8"
            actions={
              <Link to="/history" className="inline-flex items-center gap-1 font-mono text-2xs uppercase tracking-wider text-fg-subtle hover:text-fg">
                history <ArrowRight aria-hidden className="h-3 w-3" />
              </Link>
            }
          >
            <Table label="Recent scans" columns={SCAN_COLUMNS} rows={recent} rowKey={(r) => r.key} onRowClick={(r) => navigate(r.href)} className="rounded-none border-0" />
          </Panel>
          <Panel eyebrow="newest first" title="Latest findings" className="xl:col-span-4">
            <LatestFindings findings={latest} />
          </Panel>
        </div>
      )}

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
        <Panel eyebrow="hypothesis // local model" title="AI triage" className="xl:col-span-8">
          {ai ? (
            <dl className="grid grid-cols-2 gap-x-6 gap-y-4 sm:grid-cols-5">
              {[
                { k: 'Analyzed', v: ai.total_analyzed, tone: 'text-fg' },
                { k: 'Needs verification', v: ai.needs_verification, tone: 'text-fg' },
                { k: 'Likely true positive', v: ai.likely_true_positives, tone: ai.likely_true_positives ? 'text-crimson-fg' : 'text-fg' },
                { k: 'Likely false positive', v: ai.likely_false_positives, tone: 'text-emerald-fg' },
                { k: 'High priority', v: ai.high_priority_count, tone: ai.high_priority_count ? 'text-crimson-fg' : 'text-fg' },
              ].map((s) => (
                <div key={s.k} className="flex flex-col gap-1 border-l border-dashed border-line-strong pl-3">
                  <dt className="label-mono">{s.k}</dt>
                  <dd className={`font-mono text-xl font-semibold tabular ${s.tone}`}>{s.v}</dd>
                </div>
              ))}
            </dl>
          ) : (
            <p className="font-mono text-xs text-fg-subtle">// AI overview unavailable. The local model may be offline.</p>
          )}
          <p className="mt-4 border-t border-dashed border-line pt-3 text-xs text-fg-subtle">
            AI verdicts are hypotheses from the local model. A finding is only marked fixed after the detection tool re-runs clean.
          </p>
        </Panel>
        <Panel eyebrow="system" title="Readiness" className="xl:col-span-4">
          <Readiness data={data} />
        </Panel>
      </div>
    </div>
  );
}
