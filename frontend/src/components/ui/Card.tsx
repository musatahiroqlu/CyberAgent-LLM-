import { forwardRef, type HTMLAttributes, type ReactNode } from 'react';
import { cn } from '../../lib/cn';

export interface CardProps extends HTMLAttributes<HTMLDivElement> {
  /** Hover tint for cards that are clickable or link targets. */
  interactive?: boolean;
  /** Hover accent tone when interactive. */
  accent?: 'crimson' | 'emerald';
  padded?: boolean;
}

export const Card = forwardRef<HTMLDivElement, CardProps>(function Card(
  { interactive = false, accent = 'crimson', padded = true, className, ...rest },
  ref
) {
  return (
    <div
      ref={ref}
      className={cn(
        'relative rounded-md border border-line bg-surface-2 shadow-inner-glow',
        padded && 'p-4',
        interactive &&
          'transition-colors duration-fast focus-within:border-line-strong',
        interactive && (accent === 'crimson' ? 'hover:border-crimson-bright/70' : 'hover:border-emerald-bright/70'),
        className
      )}
      {...rest}
    />
  );
});

export interface PanelProps extends Omit<HTMLAttributes<HTMLElement>, 'title'> {
  title?: ReactNode;
  /** Small monospace label above the title, e.g. "SCN-0042". */
  eyebrow?: ReactNode;
  actions?: ReactNode;
  footer?: ReactNode;
  /** Draws corner ticks. On by default. */
  ticks?: boolean;
  bodyClassName?: string;
  /** Remove body padding (for tables, terminals). */
  flush?: boolean;
}

/** Titled section with hairline border and corner ticks. Renders as <section> labelled by its title. */
export function Panel({ title, eyebrow, actions, footer, ticks = true, flush = false, className, bodyClassName, children, ...rest }: PanelProps) {
  return (
    <section
      className={cn('relative flex min-w-0 flex-col rounded-md border border-line bg-surface-2 shadow-inner-glow', ticks && 'corner-ticks', className)}
      {...rest}
    >
      {(title || eyebrow || actions) && (
        <header className="flex min-h-11 items-center justify-between gap-3 border-b border-dashed border-line-strong px-4 py-2.5">
          <div className="min-w-0">
            {eyebrow && <div className="label-mono mb-0.5">{eyebrow}</div>}
            {title && <h2 className="truncate font-mono text-sm font-semibold uppercase tracking-wider text-fg">{title}</h2>}
          </div>
          {actions && <div className="flex shrink-0 items-center gap-1.5">{actions}</div>}
        </header>
      )}
      <div className={cn('min-w-0 flex-1', !flush && 'p-4', bodyClassName)}>{children}</div>
      {footer && <footer className="border-t border-dashed border-line-strong px-4 py-2.5">{footer}</footer>}
    </section>
  );
}
