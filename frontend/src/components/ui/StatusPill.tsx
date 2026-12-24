import { cn } from '../../lib/cn';
import { humanizeStatus, statusTone, type StatusTone } from '../../lib/status';

const DOT: Record<StatusTone, string> = {
  live: 'bg-emerald-bright animate-ca-pulse',
  ok: 'bg-emerald-bright',
  risk: 'bg-crimson-bright',
  warn: 'border border-fg-muted bg-transparent',
  idle: 'bg-fg-subtle',
};

const TEXT: Record<StatusTone, string> = {
  live: 'text-emerald-fg',
  ok: 'text-emerald-fg',
  risk: 'text-crimson-fg',
  warn: 'text-fg',
  idle: 'text-fg-muted',
};

export interface StatusPillProps {
  status: string;
  /** Override the label (defaults to the humanised status). */
  label?: string;
  tone?: StatusTone;
  className?: string;
}

/** Square-cornered status indicator: dot + monospace label. */
export function StatusPill({ status, label, tone, className }: StatusPillProps) {
  const t = tone ?? statusTone(status);
  return (
    <span
      className={cn(
        'inline-flex h-6 items-center gap-2 whitespace-nowrap rounded-sm border border-line bg-surface-2 px-2 font-mono text-2xs uppercase tracking-wider',
        TEXT[t],
        className
      )}
    >
      <span aria-hidden className={cn('h-1.5 w-1.5 shrink-0', DOT[t])} />
      {label ?? humanizeStatus(status)}
    </span>
  );
}

/** Bare connection dot, used in the topbar. */
export function StatusDot({ tone, className }: { tone: StatusTone; className?: string }) {
  return <span aria-hidden className={cn('inline-block h-1.5 w-1.5 shrink-0', DOT[tone], className)} />;
}
