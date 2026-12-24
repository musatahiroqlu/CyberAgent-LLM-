import { useState, type ReactNode } from 'react';
import { Check, Copy } from 'lucide-react';
import { cn } from '../../lib/cn';

const REDACTION = /(\[REDACTED\])/g;

/** Renders backend "[REDACTED]" markers as visible blocks so they never read as real values. */
function renderRedacted(line: string): ReactNode {
  if (!line.includes('[REDACTED]')) return line;
  return line.split(REDACTION).map((part, i) =>
    part === '[REDACTED]' ? (
      <span key={i} className="mx-px rounded-sm border border-crimson-bright/40 bg-crimson-bright/15 px-1 text-crimson-fg" title="Redacted secret">
        ██ redacted
      </span>
    ) : (
      <span key={i}>{part}</span>
    )
  );
}

export interface CodeBlockProps {
  code: string;
  /** Number of the first line (e.g. finding line minus context). */
  startLine?: number;
  /** Line number (in file terms) to highlight. */
  highlightLine?: number | null;
  filename?: string;
  language?: string;
  maxHeight?: string;
  copyable?: boolean;
  className?: string;
}

export function CodeBlock({ code, startLine = 1, highlightLine, filename, language, maxHeight = '360px', copyable = true, className }: CodeBlockProps) {
  const [copied, setCopied] = useState(false);
  const lines = code.replace(/\n$/, '').split('\n');
  const width = String(startLine + lines.length - 1).length;

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(code);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      // clipboard unavailable
    }
  };

  return (
    <figure className={cn('min-w-0 overflow-hidden rounded-md border border-line bg-canvas', className)}>
      {(filename || language || copyable) && (
        <figcaption className="flex h-8 items-center justify-between gap-2 border-b border-line bg-surface-1 px-3">
          <span className="truncate font-mono text-2xs text-fg-muted">{filename ?? ''}</span>
          <span className="flex items-center gap-2">
            {language && <span className="label-mono">{language}</span>}
            {copyable && (
              <button
                type="button"
                onClick={copy}
                aria-label={copied ? 'Copied' : 'Copy code'}
                className="flex h-6 w-6 items-center justify-center rounded-sm text-fg-subtle hover:bg-surface-3 hover:text-fg"
              >
                {copied ? <Check className="h-3.5 w-3.5 text-emerald-fg" /> : <Copy className="h-3.5 w-3.5" />}
              </button>
            )}
          </span>
        </figcaption>
      )}
      <pre tabIndex={0} className="overflow-auto py-2 font-mono text-xs leading-[1.65]" style={{ maxHeight }}>
        <code>
          {lines.map((line, i) => {
            const no = startLine + i;
            const hl = highlightLine === no;
            return (
              <div key={i} className={cn('flex', hl && 'bg-crimson-bright/10 shadow-[inset_2px_0_0_0_rgb(var(--crimson-bright))]')}>
                <span aria-hidden className={cn('shrink-0 select-none px-3 text-right tabular', hl ? 'text-crimson-fg' : 'text-fg-subtle/70')} style={{ width: `${width + 2}ch`, boxSizing: 'content-box' }}>
                  {no}
                </span>
                <span className="whitespace-pre pr-4 text-fg">{renderRedacted(line) || ' '}</span>
              </div>
            );
          })}
        </code>
      </pre>
    </figure>
  );
}
