import { useCallback, useEffect, useLayoutEffect, useRef, useState, type ReactNode } from 'react';
import { ArrowDown } from 'lucide-react';
import { cn } from '../../lib/cn';

export type LogLevel = 'info' | 'highlight' | 'warn' | 'error' | 'muted';

export interface TerminalLine {
  id: string | number;
  text: string;
  level?: LogLevel;
  /** Tool or stage prefix, e.g. "semgrep". */
  source?: string;
  /** Pre-formatted timestamp, e.g. "12:04:31". */
  time?: string;
}

const LEVEL_CLASS: Record<LogLevel, string> = {
  info: 'text-fg-muted',
  highlight: 'text-emerald-fg',
  warn: 'text-fg',
  error: 'text-crimson-fg',
  muted: 'text-fg-subtle',
};

const LEVEL_MARK: Record<LogLevel, string> = {
  info: ' ',
  highlight: '+',
  warn: '!',
  error: 'x',
  muted: ' ',
};

/** Heuristic level for raw tool output lines. */
export function classifyLogLine(text: string): LogLevel {
  const t = text.toLowerCase();
  if (/\b(error|failed|fatal|exception|traceback|denied|blocked)\b/.test(t)) return 'error';
  if (/\b(warn|warning|timeout|skipp?ed|deprecated)\b/.test(t)) return 'warn';
  if (/\b(found|finding|discovered|completed|success|verified|done)\b/.test(t)) return 'highlight';
  if (/^\s*(---|===|#)/.test(text)) return 'muted';
  return 'info';
}

export interface TerminalProps {
  lines: TerminalLine[];
  label: string;
  title?: ReactNode;
  /** Status slot in the title bar (e.g. "LIVE" pill). */
  status?: ReactNode;
  height?: string;
  /** Text shown when there are no lines. */
  emptyText?: string;
  className?: string;
}

const BOTTOM_THRESHOLD = 24;

/**
 * Log stream. Follows new output until the user scrolls up; then auto-scroll locks and a
 * "N new lines" button appears that jumps back to the bottom and resumes following.
 */
export function Terminal({ lines, label, title, status, height = '360px', emptyText = 'waiting for output', className }: TerminalProps) {
  const scroller = useRef<HTMLDivElement>(null);
  const [follow, setFollow] = useState(true);
  const [unseen, setUnseen] = useState(0);
  /** Id of the newest line the user has seen; survives buffer trimming (fixed-length ring buffers). */
  const lastSeenId = useRef<TerminalLine['id'] | null>(lines.length ? lines[lines.length - 1].id : null);

  const markSeen = useCallback(() => {
    lastSeenId.current = lines.length ? lines[lines.length - 1].id : null;
    setUnseen(0);
  }, [lines]);

  const atBottom = () => {
    const el = scroller.current;
    if (!el) return true;
    return el.scrollHeight - el.scrollTop - el.clientHeight < BOTTOM_THRESHOLD;
  };

  const jumpToBottom = useCallback(() => {
    const el = scroller.current;
    if (el) el.scrollTop = el.scrollHeight;
    setFollow(true);
    markSeen();
  }, [markSeen]);

  useLayoutEffect(() => {
    if (follow) {
      const el = scroller.current;
      if (el) el.scrollTop = el.scrollHeight;
      lastSeenId.current = lines.length ? lines[lines.length - 1].id : null;
      return;
    }
    const idx = lastSeenId.current === null ? -1 : lines.findIndex((l) => l.id === lastSeenId.current);
    setUnseen(idx < 0 ? lines.length : lines.length - 1 - idx);
  }, [lines, follow]);

  useEffect(() => {
    if (lines.length === 0) {
      setFollow(true);
      setUnseen(0);
      lastSeenId.current = null;
    }
  }, [lines.length]);

  const onScroll = () => {
    const bottom = atBottom();
    if (bottom && !follow) {
      setFollow(true);
      markSeen();
    } else if (!bottom && follow) {
      setFollow(false);
      lastSeenId.current = lines.length ? lines[lines.length - 1].id : null;
    }
  };

  return (
    <div className={cn('relative flex min-w-0 flex-col overflow-hidden rounded-md border border-line bg-canvas', className)}>
      <div className="flex h-8 items-center justify-between gap-2 border-b border-line bg-surface-1 px-3">
        <div className="flex min-w-0 items-center gap-2 font-mono text-2xs uppercase tracking-wider text-fg-subtle">
          <span aria-hidden className="text-crimson-fg">$</span>
          <span className="truncate">{title ?? label}</span>
        </div>
        <div className="flex items-center gap-2">
          {!follow && <span className="font-mono text-label uppercase text-fg-subtle">scroll locked</span>}
          {status}
        </div>
      </div>
      <div
        ref={scroller}
        role="log"
        aria-label={label}
        aria-live="off"
        tabIndex={0}
        onScroll={onScroll}
        className="min-h-0 shrink-0 overflow-auto py-2 font-mono text-xs leading-[1.6]"
        style={{ height }}
      >
        {lines.length === 0 ? (
          <div className="px-3 text-fg-subtle">
            <span className="text-crimson-fg">&gt;</span> {emptyText}
            <span aria-hidden className="animate-ca-blink"> ▌</span>
          </div>
        ) : (
          lines.map((l, i) => {
            const level = l.level ?? 'info';
            return (
              <div key={l.id} className={cn('flex gap-3 whitespace-pre-wrap break-all px-3 hover:bg-surface-2', LEVEL_CLASS[level])}>
                <span aria-hidden className="w-8 shrink-0 select-none text-right tabular text-fg-subtle/60">
                  {i + 1}
                </span>
                <span aria-hidden className="w-2 shrink-0 select-none text-fg-subtle">
                  {LEVEL_MARK[level]}
                </span>
                {l.time && <span className="shrink-0 select-none text-fg-subtle">{l.time}</span>}
                {l.source && <span className="shrink-0 text-fg-subtle">[{l.source}]</span>}
                <span className="min-w-0">{l.text}</span>
              </div>
            );
          })
        )}
      </div>
      {!follow && unseen > 0 && (
        <button
          type="button"
          onClick={jumpToBottom}
          className="lift absolute bottom-3 left-1/2 inline-flex h-7 -translate-x-1/2 items-center gap-1.5 rounded-sm border border-emerald-bright/60 bg-surface-3 px-2.5 font-mono text-2xs uppercase tracking-wider text-emerald-fg"
        >
          <ArrowDown aria-hidden className="h-3 w-3" />
          {unseen} new {unseen === 1 ? 'line' : 'lines'}
        </button>
      )}
    </div>
  );
}
