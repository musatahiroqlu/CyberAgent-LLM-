import type { ReactNode } from 'react';
import { Check, Minus, X } from 'lucide-react';
import { cn } from '../../lib/cn';

export type StepStatus = 'pending' | 'active' | 'done' | 'error' | 'skipped';

export interface StepItem {
  id: string;
  label: ReactNode;
  status: StepStatus;
  /** Right-aligned meta, e.g. duration "12.4s". */
  meta?: ReactNode;
  /** Body under the label (vertical layout only), e.g. latest log line. */
  detail?: ReactNode;
}

const STATUS_LABEL: Record<StepStatus, string> = {
  pending: 'pending',
  active: 'in progress',
  done: 'complete',
  error: 'failed',
  skipped: 'skipped',
};

function Marker({ status, index }: { status: StepStatus; index: number }) {
  const base = 'flex h-6 w-6 shrink-0 items-center justify-center rounded-sm border font-mono text-2xs tabular';
  switch (status) {
    case 'done':
      return (
        <span className={cn(base, 'border-emerald-bright/70 bg-emerald-bright/10 text-emerald-fg')}>
          <Check aria-hidden className="h-3.5 w-3.5" />
        </span>
      );
    case 'error':
      return (
        <span className={cn(base, 'border-crimson-bright/70 bg-crimson-bright/10 text-crimson-fg')}>
          <X aria-hidden className="h-3.5 w-3.5" />
        </span>
      );
    case 'skipped':
      return (
        <span className={cn(base, 'border-dashed border-line-strong text-fg-subtle')}>
          <Minus aria-hidden className="h-3.5 w-3.5" />
        </span>
      );
    case 'active':
      return (
        <span className={cn(base, 'border-emerald-bright text-emerald-fg')}>
          <span aria-hidden className="h-2 w-2 animate-ca-pulse bg-emerald-bright" />
        </span>
      );
    default:
      return <span className={cn(base, 'border-line-strong text-fg-subtle')}>{String(index + 1).padStart(2, '0')}</span>;
  }
}

export interface StepsProps {
  items: StepItem[];
  orientation?: 'horizontal' | 'vertical';
  label: string;
  className?: string;
}

export function Steps({ items, orientation = 'horizontal', label, className }: StepsProps) {
  if (orientation === 'horizontal') {
    return (
      <ol aria-label={label} className={cn('flex w-full items-center gap-2', className)}>
        {items.map((s, i) => (
          <li key={s.id} className="flex min-w-0 flex-1 items-center gap-2" aria-current={s.status === 'active' ? 'step' : undefined}>
            <Marker status={s.status} index={i} />
            <span className={cn('truncate font-mono text-xs uppercase tracking-wider', s.status === 'active' ? 'text-fg' : 'text-fg-subtle')}>
              {s.label}
              <span className="sr-only"> ({STATUS_LABEL[s.status]})</span>
            </span>
            {i < items.length - 1 && <span aria-hidden className={cn('h-px min-w-4 flex-1', s.status === 'done' ? 'bg-emerald-bright/60' : 'border-t border-dashed border-line-strong')} />}
          </li>
        ))}
      </ol>
    );
  }
  return (
    <ol aria-label={label} className={cn('flex flex-col', className)}>
      {items.map((s, i) => (
        <li key={s.id} className="relative flex gap-3 pb-4 last:pb-0" aria-current={s.status === 'active' ? 'step' : undefined}>
          {i < items.length - 1 && <span aria-hidden className="absolute bottom-0 left-3 top-7 border-l border-dashed border-line-strong" />}
          <Marker status={s.status} index={i} />
          <div className="min-w-0 flex-1 pt-0.5">
            <div className="flex items-baseline justify-between gap-2">
              <span className={cn('truncate font-mono text-xs uppercase tracking-wider', s.status === 'pending' ? 'text-fg-subtle' : 'text-fg')}>
                {s.label}
                <span className="sr-only"> ({STATUS_LABEL[s.status]})</span>
              </span>
              {s.meta && <span className="tabular shrink-0 font-mono text-2xs text-fg-subtle">{s.meta}</span>}
            </div>
            {s.detail && <div className="mt-1 truncate font-mono text-2xs text-fg-muted">{s.detail}</div>}
          </div>
        </li>
      ))}
    </ol>
  );
}
