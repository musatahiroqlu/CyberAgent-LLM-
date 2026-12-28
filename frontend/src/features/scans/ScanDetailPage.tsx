import { useMemo } from 'react';
import { Link, useParams } from 'react-router-dom';
import { ArrowRight, FileText, ShieldAlert } from 'lucide-react';
import { api } from '../../services/api';
import type { Finding, ScanTask } from '../../types';
import { useAsync } from '../../lib/hooks/useAsync';
import { useNow } from '../../lib/hooks/useNow';
import { useScanLive } from '../../lib/hooks/useScanLive';
import { absoluteTime, findingCode, formatDuration, formatLocation, parseDate, scanCode } from '../../lib/format';
import { isScanFinished, pipelineSteps, taskProgress } from '../../lib/scanPipeline';
import { SEVERITIES } from '../../lib/severity';
import { statusTone } from '../../lib/status';
import {
  Badge,
  ButtonLink,
  EmptyState,
  ErrorState,
  PageHeader,
  Panel,
  Progress,
  SeverityDot,
  Skeleton,
  StatusBadge,
  StatusPill,
  Steps,
  Table,
  Terminal,
  ToolBadge,
  type Column,
} from '../../components/ui';
import { StopScanButton } from '../../components/domain/StopScanButton';

const PER_SEVERITY = 4;

const TASK_COLUMNS: Column<ScanTask>[] = [
  { key: 'tool', header: 'Tool', width: 'w-40', cell: (t) => <ToolBadge tool={t.tool_name} />, sortValue: (t) => t.tool_name },
  {
    key: 'stage',
    header: 'Stage',
    cell: (t) => (
      <div className="min-w-0 max-w-[280px]">
        <div className="truncate text-fg">{t.stage_name}</div>
        {t.error_message ? (
          <div className="truncate font-mono text-2xs text-crimson-fg" title={t.error_message}>
            ! {t.error_message}
          </div>
        ) : (
          t.command_summary && <div className="truncate font-mono text-2xs text-fg-subtle">{t.command_summary}</div>
        )}
      </div>
    ),
  },
  { key: 'status', header: 'Status', width: 'w-32', cell: (t) => <StatusBadge status={t.status} />, sortValue: (t) => t.status },
  { key: 'found', header: 'Found', width: 'w-20', align: 'right', mono: true, cell: (t) => t.findings_found, sortValue: (t) => t.findings_found },
  { key: 'time', header: 'Time', width: 'w-24', align: 'right', mono: true, cell: (t) => <span className="text-fg-muted">{formatDuration(t.duration_seconds)}</span>, sortValue: (t) => t.duration_seconds ?? -1 },
];

/** Severity-grouped finding summary for the right column. */
function FindingSummary({ scanId, findings, loading }: { scanId: number; findings: Finding[] | null; loading: boolean }) {
  if (loading && !findings) return <Skeleton label="loading findings" />;
  if (!findings || findings.length === 0) {
    return <EmptyState code="0 FINDINGS" title="Nothing yet" description="Findings appear here as each tool's output is normalised." className="py-8" />;
  }
  const groups = SEVERITIES.map((s) => ({ meta: s, items: findings.filter((f) => f.severity === s.key) })).filter((g) => g.items.length > 0);
  return (
    <div className="flex flex-col gap-4">
      <div className="flex h-1.5 w-full overflow-hidden bg-surface-3" aria-hidden>
        {groups.map((g) => (
          <span key={g.meta.key} className={`h-full ${g.meta.textClass} bg-current`} style={{ width: `${(g.items.length / findings.length) * 100}%` }} />
        ))}
      </div>
      {groups.map((g) => (
        <section key={g.meta.key} aria-label={`${g.meta.label} findings`}>
          <h3 className="mb-1 flex items-center justify-between border-b border-dashed border-line-strong pb-1">
            <span className="flex items-center gap-2 font-mono text-xs uppercase tracking-wider text-fg">
              <SeverityDot severity={g.meta.key} size={10} />
              {g.meta.label}
            </span>
            <span className="font-mono text-xs tabular text-fg-muted">{g.items.length}</span>
          </h3>
          <ul>
            {g.items.slice(0, PER_SEVERITY).map((f) => (
              <li key={f.id}>
                <Link to={`/findings?id=${f.id}`} className="group flex items-baseline gap-2 py-1 hover:text-fg">
                  <span className="shrink-0 font-mono text-2xs text-fg-subtle">{findingCode(f.id)}</span>
                  <span className="min-w-0 flex-1 truncate text-sm text-fg-muted group-hover:text-fg">{f.title}</span>
                </Link>
                <div className="truncate pl-[52px] font-mono text-2xs text-fg-subtle">{formatLocation(f.affected_location, f.line_number)}</div>
              </li>
            ))}
          </ul>
          {g.items.length > PER_SEVERITY && (
            <Link to={`/findings?scan_id=${scanId}&severity=${g.meta.key}`} className="mt-1 inline-flex items-center gap-1 font-mono text-2xs uppercase tracking-wider text-fg-subtle hover:text-fg">
              +{g.items.length - PER_SEVERITY} more <ArrowRight aria-hidden className="h-3 w-3" />
            </Link>
          )}
        </section>
      ))}
    </div>
  );
}

export function ScanDetailPage() {
  const { id } = useParams();
  const scanId = Number(id);
  const valid = Number.isInteger(scanId) && scanId > 0;
  const live = useScanLive(valid ? scanId : 0);
  const findings = useAsync(() => (valid ? api.getFindings({ scan_id: scanId }) : Promise.resolve([] as Finding[])), [scanId, live.findingsVersion]);
  const scan = live.scan;
  const running = scan ? !isScanFinished(scan) : false;
  const now = useNow(1000, running);

  const sortedFindings = useMemo(() => findings.data, [findings.data]);

  if (!valid) {
    return <EmptyState code="ERR 400" title="Invalid scan id" description={`"${id ?? ''}" is not a scan number.`} action={<ButtonLink to="/history">All scans</ButtonLink>} />;
  }

  if (!scan) {
    return (
      <>
        <PageHeader eyebrow={`operations // scans // ${scanCode(scanId)}`} title={scanCode(scanId)} />
        {live.error ? <ErrorState message={live.error} onRetry={() => void live.reload()} /> : <Skeleton label={`loading ${scanCode(scanId)}`} lines={5} />}
      </>
    );
  }

  const p = taskProgress(scan.tasks);
  const started = parseDate(scan.started_at)?.getTime();
  const elapsed = running ? (started ? (now - started) / 1000 : null) : scan.duration_seconds;
  const socketState = live.socket === 'open' ? 'running' : running ? 'partial' : 'idle';

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        eyebrow={`operations // scans // ${scanCode(scan.id)}`}
        title={
          <span className="flex flex-wrap items-center gap-3">
            {scanCode(scan.id)}
            <span className="text-fg-subtle">·</span>
            <span className="text-fg-muted">{scan.project_name ?? `project ${scan.project_id}`}</span>
          </span>
        }
        description={`${scan.target_display} · ${scan.intensity} · ${scan.categories.join(', ') || 'auto'}`}
        actions={
          <>
            <StatusPill status={scan.status} label={running ? 'live' : undefined} />
            <span className="font-mono text-xs tabular text-fg-muted" aria-label="Elapsed time">
              {formatDuration(elapsed)}
            </span>
            {running && <StopScanButton scanId={scan.id} onStopped={() => void live.reload()} size="md" />}
            <ButtonLink to={`/findings?scan_id=${scan.id}`} variant="secondary" leadingIcon={<ShieldAlert />}>
              Findings ({scan.findings_count})
            </ButtonLink>
            <ButtonLink to={`/reports?scan_id=${scan.id}`} variant="primary" leadingIcon={<FileText />} aria-disabled={running || undefined} onClick={(e) => running && e.preventDefault()}>
              Report
            </ButtonLink>
          </>
        }
      />

      {scan.error_message && (
        <p role="alert" className="-mt-2 rounded-sm border border-crimson-bright/50 bg-crimson-bright/10 px-3 py-2 font-mono text-xs text-crimson-fg">
          ! {scan.error_message}
        </p>
      )}

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
        <div className="flex min-w-0 flex-col gap-6 xl:col-span-8">
          <Panel
            eyebrow={`stage: ${scan.current_stage.replace(/_/g, ' ')}${scan.active_tool ? ` · ${scan.active_tool}` : ''}`}
            title="Pipeline"
            actions={<span className="font-mono text-2xs tabular text-fg-subtle">{p.done + p.failed}/{p.total} tools</span>}
            bodyClassName="flex flex-col gap-4"
          >
            <Steps label={`${scanCode(scan.id)} pipeline`} items={pipelineSteps(scan)} />
            <Progress label={`${scanCode(scan.id)} progress`} value={p.pct} tone={p.failed ? 'crimson' : 'emerald'} showValue />
          </Panel>

          <Terminal
            label={`${scanCode(scan.id)} log`}
            title={`${scanCode(scan.id).toLowerCase()}.log`}
            lines={live.lines}
            height="420px"
            emptyText={running ? 'waiting for tool output' : 'no log output was stored for this scan'}
            status={<StatusPill status={socketState} tone={live.socket === 'open' ? 'live' : 'idle'} label={live.socket === 'open' ? 'ws live' : running ? 'polling' : 'archived'} />}
          />

          <Panel eyebrow={`${scan.tasks.length} planned`} title="Tool tasks" flush>
            <Table
              label="Tool tasks"
              columns={TASK_COLUMNS}
              rows={scan.tasks}
              rowKey={(t) => t.id}
              className="rounded-none border-0"
              empty={<div className="py-8 text-center font-mono text-xs text-fg-subtle">// no tasks were planned</div>}
            />
          </Panel>
        </div>

        <div className="flex min-w-0 flex-col gap-6 xl:col-span-4">
          <Panel
            eyebrow={findings.data ? `${findings.data.length} unique` : 'findings'}
            title="Findings by severity"
            actions={
              <Link to={`/findings?scan_id=${scan.id}`} className="inline-flex items-center gap-1 font-mono text-2xs uppercase tracking-wider text-fg-subtle hover:text-fg">
                all <ArrowRight aria-hidden className="h-3 w-3" />
              </Link>
            }
          >
            <FindingSummary scanId={scan.id} findings={sortedFindings} loading={findings.loading} />
          </Panel>

          <Panel eyebrow="metadata" title="Scan">
            <dl className="grid grid-cols-2 gap-x-4 gap-y-3">
              {[
                ['created', absoluteTime(scan.created_at)],
                ['started', absoluteTime(scan.started_at)],
                ['completed', absoluteTime(scan.completed_at)],
                ['duration', formatDuration(scan.duration_seconds)],
                ['intensity', scan.intensity],
                ['active approved', scan.active_scan_approved ? 'yes' : 'no'],
              ].map(([k, v]) => (
                <div key={k} className="flex min-w-0 flex-col gap-0.5">
                  <dt className="label-mono">{k}</dt>
                  <dd className="truncate font-mono text-xs tabular text-fg">{v}</dd>
                </div>
              ))}
            </dl>
            <div className="mt-4 flex flex-wrap gap-1.5 border-t border-dashed border-line pt-3">
              {(scan.selected_tools.length ? scan.selected_tools : scan.tasks.map((t) => t.tool_name)).map((t) => (
                <ToolBadge key={t} tool={t} />
              ))}
            </div>
          </Panel>

          {scan.summary_text && (
            <Panel eyebrow="hypothesis // local model" title="Executive summary">
              <p className="whitespace-pre-wrap text-sm leading-relaxed text-fg-muted">{scan.summary_text}</p>
              <Badge tone="outline" className="mt-3 border-dashed">
                AI-generated · verify before acting
              </Badge>
            </Panel>
          )}

          {statusTone(scan.status) === 'risk' && !scan.error_message && (
            <p className="font-mono text-2xs text-crimson-fg">! scan ended with status “{scan.status}”. Check the tool tasks for errors.</p>
          )}
        </div>
      </div>
    </div>
  );
}
