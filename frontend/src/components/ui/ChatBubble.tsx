import type { ReactNode } from 'react';
import { cn } from '../../lib/cn';

export interface SourceChip {
  id: string;
  label: string;
  onClick?: () => void;
  href?: string;
}

export interface ChatBubbleProps {
  role: 'user' | 'assistant';
  children?: ReactNode;
  /** Assistant answers are hypotheses until verified. */
  hypothesis?: boolean;
  /** Shows the "thinking" state instead of content. */
  pending?: boolean;
  sources?: SourceChip[];
  meta?: ReactNode;
  className?: string;
}

function Chip({ s }: { s: SourceChip }) {
  const cls =
    'inline-flex h-6 items-center gap-1 rounded-sm border border-line-strong bg-surface-1 px-1.5 font-mono text-2xs text-fg-muted transition-colors duration-fast hover:border-crimson-bright/60 hover:text-fg';
  if (s.href) {
    return (
      <a href={s.href} className={cls}>
        <span aria-hidden className="text-fg-subtle">#</span>
        {s.label}
      </a>
    );
  }
  return (
    <button type="button" onClick={s.onClick} className={cls}>
      <span aria-hidden className="text-fg-subtle">#</span>
      {s.label}
    </button>
  );
}

export function ChatBubble({ role, children, hypothesis = false, pending = false, sources, meta, className }: ChatBubbleProps) {
  const isUser = role === 'user';
  return (
    <div className={cn('flex w-full', isUser ? 'justify-end' : 'justify-start', className)}>
      <article
        aria-label={isUser ? 'You' : 'Analyst'}
        aria-busy={pending || undefined}
        className={cn(
          'max-w-[min(720px,88%)] rounded-md border px-3.5 py-3',
          isUser ? 'border-crimson-bright/35 bg-crimson-bright/[0.09]' : 'border-line bg-surface-2'
        )}
      >
        <header className="mb-1.5 flex items-center gap-2">
          <span className="label-mono">{isUser ? 'you' : 'analyst'}</span>
          {!isUser && hypothesis && (
            <span className="rounded-sm border border-dashed border-line-strong px-1 font-mono text-label uppercase tracking-wider text-fg-muted">hypothesis</span>
          )}
          {meta && <span className="ml-auto font-mono text-label text-fg-subtle">{meta}</span>}
        </header>
        {pending ? (
          <div role="status" className="font-mono text-xs text-fg-muted">
            thinking<span className="animate-ca-blink">…</span>
          </div>
        ) : (
          <div className="whitespace-pre-wrap break-words text-sm leading-relaxed text-fg">{children}</div>
        )}
        {sources && sources.length > 0 && !pending && (
          <footer className="mt-3 flex flex-wrap items-center gap-1.5 border-t border-dashed border-line pt-2.5">
            <span className="label-mono mr-1">sources</span>
            {sources.map((s) => (
              <Chip key={s.id} s={s} />
            ))}
          </footer>
        )}
      </article>
    </div>
  );
}
