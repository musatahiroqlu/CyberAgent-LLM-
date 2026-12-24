import { useCallback, useMemo } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { ArrowRight, Play, RefreshCw } from 'lucide-react';
import { api } from '../../services/api';
import type { DashboardData, Finding, Scan } from '../../types';
import { useAsync } from '../../lib/hooks/useAsync';
import { findingCode, formatDuration, formatLocation, parseDate, relativeTime, scanCode } from '../../lib/format';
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

/** Trend series derived from existing endpoints (/scans, /findings); nothing new on the backend. */
function buildSeries(scans: Scan[], findings: Finding[]): Series {
  const sorted = [...scans].sort(byCreated);
  const finished = sorted.filter(isScanFinished).slice(-SERIES_LEN);

  const day = 86_400_000;
  const today = new Date();
  today.setHours(0, 0, 0, 0);
  const perDay = Array.from({ length: 14 }, () => 0);
  for (const s of sorted) {
    const t = parseDate(s.created_at)?.getTime();
    if (t === undefined) continue;
    const idx = 13 - Math.floor((today.getTime() + day - t) / day);
    if (idx >= 0 && idx < 14) perDay[idx] += 1;
  }
  const last7 = perDay.slice(7).reduce((a, b) => a + b, 0);
  const prev7 = perDay.slice(0, 7).reduce((a, b) => a + b, 0);

  const critHigh = new Map<number, number>();
  for (const f of findings) {
    if (f.severity === 'Critical' || f.severity === 'High') critHigh.set(f.scan_id, (critHigh.get(f.scan_id) ?? 0) + 1);
  }

  return {
    scansPerDay: perDay,
    scansDelta: sorted.length ? last7 - prev7 : null,
    openPerScan: finished.map((s) => s.findings_count),
    critHighPerScan: finished.map((s) => critHigh.get(s.id) ?? 0),
    durations: finished.filter((s) => s.duration_seconds !== null).map((s) => Math.round(s.duration_seconds ?? 0)),
  };
}

const SCAN_COLUMNS: Column<Scan>[] = [
  { key: 'id', header: 'Scan', width: 'w-28', mono: true, cell: (s) => <span className="text-fg">{scanCode(s.id)}</span>, sortValue: (s) => s.id },
  {
    key: 'project',
    header: 'Project / target',
    cell: (s) => (
      <div className="min-w-0 max-w-[240px]">
        <div className="truncate text-fg">{s.project_name ?? `Project ${s.project_id}`}</div>
        <div className="truncate font-mono text-2xs text-fg-subtle">{s.target_display}</div>
      </div>
    ),
    sortValue: (s) => s.project_name ?? '',
  },
  { key: 'status', header: 'Status', width: 'w-32', cell: (s) => <StatusBadge status={s.status} />, sortValue: (s) => s.status },
  { key: 'findings', header: 'Findings', width: 'w-24', align: 'right', mono: true, cell: (s) => s.findings_count, sortValue: (s) => s.findings_count },
  { key: 'duration', header: 'Duration', width: 'w-24', align: 'right', mono: true, cell: (s) => <span className="text-fg-muted">{formatDuration(s.duration_seconds)}</span>, sortValue: (s) => s.duration_seconds ?? -1 },
  { key: 'started', header: 'Started', width: 'w-24', align: 'right', mono: true, cell: (s) => <span className="text-fg-subtle">{relativeTime(s.started_at ?? s.created_at)}</span>, sortValue: (s) => parseDate(s.created_at)?.getTime() ?? 0 },
];

function LatestFindings({ findings }: { findings: Finding[] }) {
  if (findings.length === 0) {
    return <EmptyState code="0 FINDINGS" title="Nothing recorded yet" description="Findings appear here as soon as a scan normalises tool output." className="py-8" />;
  }
  return (
    <ul className="-mx-4 -my-2 divide-y divide-line">
      {findings.slice(0, 7).map((f) => (
        <li key={f.id}>
          <Link to={`/findings?id=${f.id}`} className="group relative flex items-start gap-3 px-4 py-2.5 hover:bg-surface-3/60">
            <span aria-hidden className="absolute inset-y-0 left-0 w-0.5 bg-crimson-bright opacity-0 transition-opacity duration-fast group-hover:opacity-100" />
            <SeverityDot severity={f.severity} size={10} labelled className="mt-1" />
            <div className="min-w-0 flex-1">
              <div className="truncate text-sm text-fg">{f.title}</div>
              <div className="truncate font-mono text-2xs text-fg-subtle">{formatLocation(f.affected_location, f.line_number)}</div>
            </div>
            <span className="shrink-0 font-mono text-2xs text-fg-subtle">{findingCode(f.id)}</span>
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
  const history = useAsync(() => Promise.all([api.getScans(), api.getFindings({})]), []);

  const data = main.data?.[0] ?? null;
  const ai = main.data?.[1] ?? null;
  const series = useMemo(() => (history.data ? buildSeries(history.data[0], history.data[1]) : null), [history.data]);

  const reloadAll = useCallback(() => {
    void main.reload();
    void history.reload();
  }, [main, history]);

  const header = (
    <PageHeader
      eyebrow="operations // dashboard"
      title="Dashboard"
      description="Security posture across local projects, from the scan database."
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
  const latestFinished = history.data ? [...history.data[0]].sort(byCreated).filter(isScanFinished).pop() : data.recent_scans.find(isScanFinished);
  const firstRun = m.total_scans === 0;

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
          footnote="last 7d vs prior 7d"
          to="/history"
        />
        <KpiCard
          label="Open findings"
          value={m.open_findings}
          series={series?.openPerScan ?? []}
          seriesLabel="Findings per scan, last 10 scans"
          tone="emerald"
          delta={series ? lastDelta(series.openPerScan) : null}
          goodWhen="down"
          footnote={`of ${m.total_findings} total`}
          to="/findings?status=open"
        />
        <KpiCard
          label="Critical / high"
          value={critHigh}
          series={series?.critHighPerScan ?? []}
          seriesLabel="Critical and high findings per scan, last 10 scans"
          tone="crimson"
          delta={series ? lastDelta(series.critHighPerScan) : null}
          goodWhen="down"
          footnote={`crit ${m.critical} · high ${m.high}`}
          to="/findings?severity=Critical,High"
          alert={m.critical > 0}
        />
        <KpiCard
          label="Last scan duration"
          value={formatDuration(latestFinished?.duration_seconds)}
          series={series?.durations ?? []}
          seriesLabel="Scan duration in seconds, last 10 scans"
          tone="neutral"
          delta={series ? lastDelta(series.durations) : null}
          deltaSuffix="s"
          goodWhen="down"
          footnote={latestFinished ? scanCode(latestFinished.id) : 'no finished scan'}
          to={latestFinished ? `/scans/${latestFinished.id}` : undefined}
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
            eyebrow={`${data.recent_scans.length} most recent`}
            title="Recent scans"
            flush
            className="xl:col-span-8"
            actions={
              <Link to="/history" className="inline-flex items-center gap-1 font-mono text-2xs uppercase tracking-wider text-fg-subtle hover:text-fg">
                history <ArrowRight aria-hidden className="h-3 w-3" />
              </Link>
            }
          >
            <Table label="Recent scans" columns={SCAN_COLUMNS} rows={data.recent_scans} rowKey={(s) => s.id} onRowClick={(s) => navigate(`/scans/${s.id}`)} className="rounded-none border-0" />
          </Panel>
          <Panel eyebrow="newest first" title="Latest findings" className="xl:col-span-4">
            <LatestFindings findings={data.latest_findings} />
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
