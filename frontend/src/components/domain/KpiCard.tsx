import type { ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { cn } from '../../lib/cn';
import { Sparkline, Trend } from '../ui';

export interface KpiCardProps {
  label: string;
  /** Pre-formatted value. */
  value: ReactNode;
  unit?: string;
  /** Oldest → newest. */
  series: number[];
  seriesLabel: string;
  tone?: 'crimson' | 'emerald' | 'neutral';
  delta?: number | null;
  deltaSuffix?: string;
  goodWhen?: 'up' | 'down' | 'none';
  footnote: string;
  to?: string;
  /** Marks the value in risk colour (e.g. critical count > 0). */
  alert?: boolean;
}

export function KpiCard({ label, value, unit, series, seriesLabel, tone = 'neutral', delta, deltaSuffix, goodWhen = 'down', footnote, to, alert }: KpiCardProps) {
  const body = (
    <>
      <div className="flex items-center justify-between gap-2">
        <span className="label-mono">{label}</span>
        {alert && <span aria-hidden className="h-1.5 w-1.5 animate-ca-pulse bg-crimson-bright" />}
      </div>
      <div className="mt-3 flex items-end justify-between gap-3">
        <span className={cn('font-mono text-2xl font-semibold leading-none tabular', alert ? 'text-crimson-fg' : 'text-fg')}>
          {value}
          {unit && <span className="ml-1 text-sm font-normal text-fg-subtle">{unit}</span>}
        </span>
        <Sparkline data={series} tone={tone} label={seriesLabel} width={92} height={30} />
      </div>
      <div className="mt-3 flex items-center gap-2 border-t border-dashed border-line pt-2.5">
        {delta !== undefined && delta !== null ? <Trend delta={delta} goodWhen={goodWhen} suffix={deltaSuffix} /> : <span className="font-mono text-2xs text-fg-subtle">■ —</span>}
        <span className="truncate font-mono text-2xs text-fg-subtle">{footnote}</span>
      </div>
    </>
  );

  const cls =
    'corner-ticks relative block rounded-md border border-line bg-surface-2 p-4 shadow-inner-glow transition-colors duration-fast hover:border-crimson-bright/70';
  return to ? (
    <Link to={to} className={cls} aria-label={`${label}: open details`}>
      {body}
    </Link>
  ) : (
    <div className={cls}>{body}</div>
  );
}
