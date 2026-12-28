import { Link } from 'react-router-dom';
import { ArrowUpRight } from 'lucide-react';
import { formatDuration, parseDate, scanCode } from '../../lib/format';
import { useScanLive } from '../../lib/hooks/useScanLive';
import { useNow } from '../../lib/hooks/useNow';
import { isScanFinished, pipelineSteps, taskProgress } from '../../lib/scanPipeline';
import { Panel, Progress, Skeleton, StatusPill, Steps, Terminal } from '../ui';
import { StopScanButton } from './StopScanButton';

/** Live card for the running scan: pipeline steps, progress, log tail and stop. */
export function ActiveScanCard({ scanId, onFinished }: { scanId: number; onFinished?: () => void }) {
  const { scan, error, lines, reload } = useScanLive(scanId, { tail: 120, onFinished });
  const now = useNow(1000);

  if (!scan) {
    return (
      <Panel eyebrow="live" title={scanCode(scanId)} className="h-full">
        {error ? <p className="font-mono text-xs text-crimson-fg">! {error}</p> : <Skeleton label={`attaching to ${scanCode(scanId)}`} />}
      </Panel>
    );
  }

  const p = taskProgress(scan.tasks);
  const running = !isScanFinished(scan);
  const started = parseDate(scan.started_at)?.getTime();
  const elapsed = running ? (started ? (now - started) / 1000 : null) : scan.duration_seconds;

  return (
    <Panel
      eyebrow={`live // ${scan.project_name ?? 'project'}`}
      title={
        <Link to={`/scans/${scan.id}`} className="inline-flex items-center gap-1 hover:text-crimson-fg">
          {scanCode(scan.id)}
          <ArrowUpRight aria-hidden className="h-3.5 w-3.5" />
        </Link>
      }
      actions={
        <>
          <span className="tabular font-mono text-2xs text-fg-subtle">{formatDuration(elapsed)}</span>
          <StatusPill status={scan.status} label={running ? 'live' : undefined} />
          {running && <StopScanButton scanId={scan.id} onStopped={reload} />}
        </>
      }
      className="h-full"
      bodyClassName="flex flex-col gap-4"
    >
      <div className="flex flex-col gap-1.5">
        <div className="flex items-center justify-between font-mono text-2xs text-fg-subtle">
          <span className="truncate">target: {scan.target_display}</span>
          <span className="tabular">
            {p.done + p.failed}/{p.total} tools
          </span>
        </div>
        <Progress label={`${scanCode(scan.id)} progress`} value={p.pct} tone={p.failed ? 'crimson' : 'emerald'} />
      </div>
      <Steps label={`${scanCode(scan.id)} pipeline`} items={pipelineSteps(scan)} />
      <Terminal label={`${scanCode(scan.id)} log tail`} title={`tail -f ${scanCode(scan.id).toLowerCase()}.log`} lines={lines} height="150px" emptyText="waiting for tool output" />
    </Panel>
  );
}
