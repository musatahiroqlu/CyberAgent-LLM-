import type { ReactNode } from 'react';
import { cn } from '../../lib/cn';
import { Progress } from './Progress';

export interface EmptyStateProps {
  /** Monospace code shown above the title, e.g. "0 RESULTS" or "ERR 503". */
  code?: string;
  title: ReactNode;
  description?: ReactNode;
  action?: ReactNode;
  icon?: ReactNode;
  tone?: 'neutral' | 'error';
  className?: string;
}

/** Empty and error states share one shape so every page handles them the same way. */
export function EmptyState({ code, title, description, action, icon, tone = 'neutral', className }: EmptyStateProps) {
  return (
    <div
      role={tone === 'error' ? 'alert' : undefined}
      className={cn(
        'grid-texture flex flex-col items-center justify-center gap-3 rounded-md border border-dashed px-6 py-12 text-center',
        tone === 'error' ? 'border-crimson-bright/50' : 'border-line-strong',
        className
      )}
    >
      {icon && <div className={cn('[&_svg]:h-6 [&_svg]:w-6', tone === 'error' ? 'text-crimson-fg' : 'text-fg-subtle')}>{icon}</div>}
      {code && <div className={cn('label-mono', tone === 'error' && 'text-crimson-fg')}>{code}</div>}
      <div className="font-mono text-md font-semibold text-fg">{title}</div>
      {description && <p className="max-w-md text-sm text-fg-muted">{description}</p>}
      {action && <div className="mt-2 flex flex-wrap justify-center gap-2">{action}</div>}
    </div>
  );
}

export function ErrorState({ message, onRetry, retryLabel = 'Retry' }: { message: string; onRetry?: () => void; retryLabel?: string }) {
  return (
    <EmptyState
      tone="error"
      code="ERR // REQUEST FAILED"
      title="Could not load data"
      description={message}
      action={
        onRetry && (
          <button
            type="button"
            onClick={onRetry}
            className="lift inline-flex h-8 items-center rounded-sm border border-crimson-bright/60 px-3 font-mono text-xs uppercase tracking-wider text-crimson-fg hover:bg-crimson-bright/10"
          >
            {retryLabel}
          </button>
        )
      }
    />
  );
}

export interface SkeletonProps {
  label?: string;
  /** Rows of placeholder lines under the label. */
  lines?: number;
  className?: string;
}

/** Loading state: monospace label + thin progress bar, no shimmer. */
export function Skeleton({ label = 'loading', lines = 0, className }: SkeletonProps) {
  return (
    <div role="status" aria-live="polite" className={cn('flex flex-col gap-3 py-6', className)}>
      <div className="flex items-center gap-2 font-mono text-xs text-fg-muted">
        <span aria-hidden className="text-crimson-fg">&gt;</span>
        <span>{label}…</span>
        <span aria-hidden className="animate-ca-blink text-fg">▌</span>
      </div>
      <Progress label={label} size="xs" tone="neutral" />
      {lines > 0 && (
        <div aria-hidden className="flex flex-col gap-2 pt-1">
          {Array.from({ length: lines }, (_, i) => (
            <div key={i} className="h-3 bg-surface-3" style={{ width: `${92 - ((i * 17) % 40)}%` }} />
          ))}
        </div>
      )}
    </div>
  );
}

export function Callout({ tone = 'neutral', title, children, className }: { tone?: 'neutral' | 'risk' | 'safe'; title?: ReactNode; children: ReactNode; className?: string }) {
  const border = tone === 'risk' ? 'border-crimson-bright/60' : tone === 'safe' ? 'border-emerald-bright/60' : 'border-line-strong';
  const bar = tone === 'risk' ? 'bg-crimson-bright' : tone === 'safe' ? 'bg-emerald-bright' : 'bg-fg-subtle';
  const text = tone === 'risk' ? 'text-crimson-fg' : tone === 'safe' ? 'text-emerald-fg' : 'text-fg';
  return (
    <div role={tone === 'risk' ? 'alert' : 'note'} className={cn('relative overflow-hidden rounded-md border bg-surface-1 py-3 pl-4 pr-3', border, className)}>
      <span aria-hidden className={cn('absolute inset-y-0 left-0 w-0.5', bar)} />
      {title && <div className={cn('mb-1 font-mono text-xs font-semibold uppercase tracking-wider', text)}>{title}</div>}
      <div className="text-sm text-fg-muted">{children}</div>
    </div>
  );
}
