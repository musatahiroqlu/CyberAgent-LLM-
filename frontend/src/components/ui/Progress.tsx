import { cn } from '../../lib/cn';

export interface ProgressProps {
  /** 0–100. Omit for an indeterminate bar. */
  value?: number;
  label: string;
  tone?: 'crimson' | 'emerald' | 'neutral';
  /** Show the percentage next to the bar. */
  showValue?: boolean;
  size?: 'xs' | 'sm';
  className?: string;
}

const FILL = {
  crimson: 'bg-crimson-bright',
  emerald: 'bg-emerald-bright',
  neutral: 'bg-fg-subtle',
};

export function Progress({ value, label, tone = 'emerald', showValue = false, size = 'sm', className }: ProgressProps) {
  const determinate = typeof value === 'number' && Number.isFinite(value);
  const pct = determinate ? Math.max(0, Math.min(100, value)) : 0;
  return (
    <div className={cn('flex items-center gap-3', className)}>
      <div
        role="progressbar"
        aria-label={label}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={determinate ? Math.round(pct) : undefined}
        aria-valuetext={determinate ? `${Math.round(pct)}%` : 'In progress'}
        className={cn('relative flex-1 overflow-hidden bg-surface-3', size === 'xs' ? 'h-px' : 'h-1')}
      >
        {determinate ? (
          <div className={cn('h-full transition-[width] duration-300 ease-out', FILL[tone])} style={{ width: `${pct}%` }} />
        ) : (
          <div className={cn('absolute inset-y-0 left-0 w-2/5 animate-ca-indeterminate', FILL[tone])} />
        )}
      </div>
      {showValue && determinate && <span className="tabular w-10 text-right font-mono text-2xs text-fg-muted">{Math.round(pct)}%</span>}
    </div>
  );
}

/** Segmented bar for discrete steps, e.g. 3/5 tools done. */
export function SegmentedProgress({ total, done, failed = 0, label, className }: { total: number; done: number; failed?: number; label: string; className?: string }) {
  return (
    <div role="progressbar" aria-label={label} aria-valuemin={0} aria-valuemax={total} aria-valuenow={done} className={cn('flex gap-0.5', className)}>
      {Array.from({ length: Math.max(total, 1) }, (_, i) => (
        <span
          key={i}
          className={cn('h-1 flex-1', i < done ? 'bg-emerald-bright' : i < done + failed ? 'bg-crimson-bright' : 'bg-surface-3')}
        />
      ))}
    </div>
  );
}
