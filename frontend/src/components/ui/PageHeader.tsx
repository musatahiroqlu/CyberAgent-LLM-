import type { ReactNode } from 'react';
import { cn } from '../../lib/cn';

export interface PageHeaderProps {
  /** Small monospace label, e.g. "OPERATIONS // 01". */
  eyebrow?: ReactNode;
  title: ReactNode;
  /** One line of description. */
  description?: ReactNode;
  /** Primary action(s), right aligned. */
  actions?: ReactNode;
  className?: string;
}

export function PageHeader({ eyebrow, title, description, actions, className }: PageHeaderProps) {
  return (
    <header className={cn('mb-6 flex flex-col gap-4 border-b border-dashed border-line-strong pb-5 md:flex-row md:items-end md:justify-between', className)}>
      <div className="min-w-0">
        {eyebrow && (
          <div className="label-mono mb-2 flex items-center gap-2">
            <span aria-hidden className="h-px w-4 bg-crimson-bright" />
            {eyebrow}
          </div>
        )}
        <h1 className="font-mono text-xl font-semibold tracking-tight text-fg">{title}</h1>
        {description && <p className="mt-1.5 max-w-3xl truncate text-sm text-fg-muted">{description}</p>}
      </div>
      {actions && <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div>}
    </header>
  );
}
