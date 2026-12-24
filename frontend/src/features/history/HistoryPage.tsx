import { useEffect, useMemo, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { ArrowRightLeft, GitCompare, Play } from 'lucide-react';
import { api } from '../../services/api';
import type { Finding, Scan } from '../../types';
import { useAsync } from '../../lib/hooks/useAsync';
import { errorMessage, findingCode, formatDuration, formatLocation, parseDate, relativeTime, scanCode } from '../../lib/format';
import { severityMeta } from '../../lib/severity';
import { isScanFinished } from '../../lib/scanPipeline';
import { cn } from '../../lib/cn';
import {
  Button,
  ButtonLink,
  EmptyState,
  ErrorState,
  FilterBar,
  IconButton,
  PageHeader,
  Panel,
  Select,
  SeverityDot,
  Skeleton,
  StatusBadge,
  Table,
  type Column,
} from '../../components/ui';

type Comparison = Awaited<ReturnType<typeof api.compareScans>>;

const byNewest = (a: Scan, b: Scan) => (parseDate(b.created_at)?.getTime() ?? 0) - (parseDate(a.created_at)?.getTime() ?? 0);
const bySeverity = (a: Finding, b: Finding) => severityMeta(b.severity).rank - severityMeta(a.severity).rank;

const COLUMNS: Column<Scan>[] = [
  { key: 'id', header: 'Scan', width: 'w-28', mono: true, cell: (s) => <span className="text-fg">{scanCode(s.id)}</span>, sortValue: (s) => s.id },
  {
    key: 'project',
    header: 'Project / target',
    cell: (s) => (
      <div className="min-w-0 max-w-[320px]">
        <div className="truncate text-fg">{s.project_name ?? `Project ${s.project_id}`}</div>
        <div className="truncate font-mono text-2xs text-fg-subtle">{s.target_display}</div>
      </div>
    ),
    sortValue: (s) => s.project_name ?? '',
  },
  { key: 'status', header: 'Status', width: 'w-32', cell: (s) => <StatusBadge status={s.status} />, sortValue: (s) => s.status },
  { key: 'intensity', header: 'Intensity', width: 'w-24', mono: true, cell: (s) => <span className="text-fg-muted">{s.intensity}</span>, sortValue: (s) => s.intensity },
  { key: 'findings', header: 'Findings', width: 'w-24', align: 'right', mono: true, cell: (s) => s.findings_count, sortValue: (s) => s.findings_count },
  { key: 'duration', header: 'Duration', width: 'w-24', align: 'right', mono: true, cell: (s) => <span className="text-fg-muted">{formatDuration(s.duration_seconds)}</span>, sortValue: (s) => s.duration_seconds ?? -1 },
  { key: 'when', header: 'Created', width: 'w-24', align: 'right', mono: true, cell: (s) => <span className="text-fg-subtle">{relativeTime(s.created_at)}</span>, sortValue: (s) => parseDate(s.created_at)?.getTime() ?? 0 },
];

function DeltaColumn({ title, tone, sign, findings, empty }: { title: string; tone: 'risk' | 'safe' | 'neutral'; sign: string; findings: Finding[]; empty: string }) {
  const color = tone === 'risk' ? 'text-crimson-fg' : tone === 'safe' ? 'text-emerald-fg' : 'text-fg';
  const bar = tone === 'risk' ? 'bg-crimson-bright' : tone === 'safe' ? 'bg-emerald-bright' : 'bg-fg-subtle';
  return (
    <section aria-label={`${title}: ${findings.length}`} className="relative flex min-w-0 flex-col rounded-md border border-line bg-surface-1">
      <span aria-hidden className={cn('absolute inset-x-0 top-0 h-0.5', bar)} />
      <header className="flex items-end justify-between gap-2 border-b border-dashed border-line-strong px-3 pb-2 pt-3">
        <h3 className="label-mono">{title}</h3>
        <span className={cn('font-mono text-2xl font-semibold leading-none tabular', color)}>
          {findings.length > 0 ? sign : ''}
          {findings.length}
        </span>
      </header>
      {findings.length === 0 ? (
        <p className="px-3 py-4 font-mono text-2xs text-fg-subtle">// {empty}</p>
      ) : (
        <ul className="max-h-[420px] overflow-y-auto">
          {[...findings].sort(bySeverity).map((f) => (
            <li key={f.id} className="border-b border-line last:border-b-0">
              <Link to={`/findings?id=${f.id}`} className="flex items-start gap-2 px-3 py-2 hover:bg-surface-3/60">
                <SeverityDot severity={f.severity} size={10} labelled className="mt-1" />
                <span className="min-w-0 flex-1">
                  <span className="block truncate text-sm text-fg">{f.title}</span>
                  <span className="block truncate font-mono text-2xs text-fg-subtle">
                    {findingCode(f.id)} · {formatLocation(f.affected_location, f.line_number)}
                  </span>
                </span>
              </Link>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

export function HistoryPage() {
  const navigate = useNavigate();
  const [params, setParams] = useSearchParams();
  const scansQ = useAsync(() => api.getScans(), []);
  const scans = useMemo(() => [...(scansQ.data ?? [])].sort(byNewest), [scansQ.data]);

  const [project, setProject] = useState('');
  const [status, setStatus] = useState('');
  const baseId = params.get('base') ? Number(params.get('base')) : null;
  const targetId = params.get('target') ? Number(params.get('target')) : null;
  const [cmp, setCmp] = useState<Comparison | null>(null);
  const [cmpError, setCmpError] = useState<string | null>(null);
  const [cmpBusy, setCmpBusy] = useState(false);

  const projects = useMemo(() => [...new Map(scans.map((s) => [s.project_id, s.project_name ?? `Project ${s.project_id}`])).entries()], [scans]);
  const finished = useMemo(() => scans.filter(isScanFinished), [scans]);
  const rows = useMemo(() => scans.filter((s) => (!project || String(s.project_id) === project) && (!status || s.status === status)), [scans, project, status]);
  const statuses = useMemo(() => [...new Set(scans.map((s) => s.status))].sort(), [scans]);

  const setPair = (base: number | null, target: number | null) => {
    const next = new URLSearchParams(params);
    if (base) next.set('base', String(base));
    else next.delete('base');
    if (target) next.set('target', String(target));
    else next.delete('target');
    setParams(next, { replace: true });
  };

  // Default pair: the two newest finished scans of the newest project.
  useEffect(() => {
    if (baseId || targetId || finished.length < 2) return;
    const pid = finished[0].project_id;
    const same = finished.filter((s) => s.project_id === pid);
    const pair = same.length >= 2 ? same : finished;
    setPair(pair[1].id, pair[0].id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [finished]);

  const compare = async () => {
    if (!baseId || !targetId || baseId === targetId) return;
    setCmpBusy(true);
    setCmpError(null);
    try {
      setCmp(await api.compareScans(baseId, targetId));
    } catch (e) {
      setCmp(null);
      setCmpError(errorMessage(e));
    } finally {
      setCmpBusy(false);
    }
  };

  // Run automatically when the pair is set (deep links like ?base=3&target=7).
  useEffect(() => {
    setCmp(null);
    if (baseId && targetId && baseId !== targetId) void compare();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [baseId, targetId]);

  const base = scans.find((s) => s.id === baseId);
  const target = scans.find((s) => s.id === targetId);
  const crossProject = base && target && base.project_id !== target.project_id;

  const scanOption = (s: Scan) => (
    <option key={s.id} value={s.id}>
      {scanCode(s.id)} · {s.project_name ?? ''} · {s.findings_count} · {relativeTime(s.created_at)}
    </option>
  );

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        eyebrow="analysis // history"
        title="History"
        description="Every scan, and a diff between any two: what is new, what was resolved, what persists."
        actions={
          <ButtonLink to="/scans/new" variant="primary" leadingIcon={<Play />}>
            New scan
          </ButtonLink>
        }
      />

      {scansQ.loading ? (
        <Skeleton label="loading scans" lines={5} />
      ) : !scansQ.data ? (
        <ErrorState message={`${scansQ.error ?? 'No data'}. Is the backend running?`} onRetry={() => void scansQ.reload()} />
      ) : scans.length === 0 ? (
        <EmptyState code="0 SCANS" title="No scans yet" description="History fills up as you run assessments." action={<ButtonLink to="/scans/new" variant="primary" leadingIcon={<Play />}>Start a scan</ButtonLink>} />
      ) : (
        <>
          <Panel eyebrow="diff" title="Compare scans" bodyClassName="flex flex-col gap-4">
            {finished.length < 2 ? (
              <p className="font-mono text-xs text-fg-subtle">// at least two finished scans are needed to compare.</p>
            ) : (
              <>
                <div className="flex flex-wrap items-end gap-3">
                  <label className="flex min-w-[240px] flex-1 flex-col gap-1.5">
                    <span className="label-mono">baseline (before)</span>
                    <Select value={baseId ?? ''} onChange={(e) => setPair(e.target.value ? Number(e.target.value) : null, targetId)}>
                      <option value="">choose…</option>
                      {finished.map(scanOption)}
                    </Select>
                  </label>
                  <IconButton label="Swap baseline and target" icon={<ArrowRightLeft />} variant="secondary" onClick={() => setPair(targetId, baseId)} disabled={!baseId || !targetId} />
                  <label className="flex min-w-[240px] flex-1 flex-col gap-1.5">
                    <span className="label-mono">target (after)</span>
                    <Select value={targetId ?? ''} onChange={(e) => setPair(baseId, e.target.value ? Number(e.target.value) : null)}>
                      <option value="">choose…</option>
                      {finished.map(scanOption)}
                    </Select>
                  </label>
                  <Button variant="secondary" leadingIcon={<GitCompare />} loading={cmpBusy} disabled={!baseId || !targetId || baseId === targetId} onClick={compare}>
                    Compare
                  </Button>
                </div>
                {baseId !== null && baseId === targetId && <p className="font-mono text-2xs text-crimson-fg">! pick two different scans</p>}
                {crossProject && <p className="font-mono text-2xs text-fg-subtle">! these scans belong to different projects; most findings will show as new/resolved.</p>}
                {cmpError && <ErrorState message={cmpError} onRetry={compare} />}
                {cmp && (
                  <>
                    <div className="flex flex-wrap items-center gap-x-6 gap-y-2 border-y border-dashed border-line-strong py-3 font-mono text-xs">
                      <span className="text-fg-subtle">
                        {scanCode(cmp.base_scan_id)} → {scanCode(cmp.target_scan_id)}
                      </span>
                      <span className="tabular text-crimson-fg">+{cmp.new_count} new</span>
                      <span className="tabular text-emerald-fg">-{cmp.resolved_count} resolved</span>
                      <span className="tabular text-fg-muted">={cmp.persisting_count} persisting</span>
                      <span className="ml-auto tabular text-fg-subtle">
                        net {cmp.new_count - cmp.resolved_count > 0 ? '+' : ''}
                        {cmp.new_count - cmp.resolved_count}
                      </span>
                    </div>
                    <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
                      <DeltaColumn title="New" tone="risk" sign="+" findings={cmp.new_findings} empty="nothing new" />
                      <DeltaColumn title="Resolved" tone="safe" sign="-" findings={cmp.resolved_findings} empty="nothing resolved" />
                      <DeltaColumn title="Persisting" tone="neutral" sign="" findings={cmp.persisting_findings} empty="nothing carried over" />
                    </div>
                  </>
                )}
              </>
            )}
          </Panel>

          <div className="flex flex-col gap-3">
            <FilterBar
              activeCount={(project ? 1 : 0) + (status ? 1 : 0)}
              onClear={() => {
                setProject('');
                setStatus('');
              }}
              trailing={<span className="font-mono text-2xs tabular text-fg-subtle">{rows.length}/{scans.length} scans</span>}
            >
              <div className="w-52">
                <Select aria-label="Project" value={project} onChange={(e) => setProject(e.target.value)}>
                  <option value="">any project</option>
                  {projects.map(([id, name]) => (
                    <option key={id} value={id}>
                      {name}
                    </option>
                  ))}
                </Select>
              </div>
              <div className="w-40">
                <Select aria-label="Status" value={status} onChange={(e) => setStatus(e.target.value)}>
                  <option value="">any status</option>
                  {statuses.map((s) => (
                    <option key={s} value={s}>
                      {s.replace(/_/g, ' ')}
                    </option>
                  ))}
                </Select>
              </div>
            </FilterBar>
            <Table
              label="All scans"
              columns={COLUMNS}
              rows={rows}
              rowKey={(s) => s.id}
              onRowClick={(s) => navigate(`/scans/${s.id}`)}
              initialSort={{ key: 'when', dir: 'desc' }}
              virtualize={{ rowHeight: 53 }}
              maxHeight="calc(100vh - 220px)"
              empty={<EmptyState code="0 MATCHES" title="No scans match these filters" className="border-0" />}
            />
          </div>
        </>
      )}
    </div>
  );
}
