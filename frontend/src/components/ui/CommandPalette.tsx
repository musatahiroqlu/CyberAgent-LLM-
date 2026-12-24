import { useEffect, useId, useMemo, useRef, useState, type KeyboardEvent, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { CornerDownLeft, Search } from 'lucide-react';
import { cn } from '../../lib/cn';
import { useFocusTrap } from '../../lib/hooks/useFocusTrap';
import { Kbd, KbdCombo } from './Kbd';

export interface Command {
  id: string;
  label: string;
  group: string;
  hint?: string;
  keywords?: string[];
  icon?: ReactNode;
  shortcut?: string[];
  /** Results the host already matched (e.g. server-side finding search): shown without fuzzy filtering. */
  pinned?: boolean;
  run: () => void;
}

const PINNED_SCORE = 500;

/** Scores, filters and groups commands. Groups are ordered by their best match, so each header appears once. */
export function rankCommands(commands: Command[], query: string, limit = 40): Command[] {
  const q = query.trim();
  const scored: { c: Command; s: number; order: number }[] = [];
  commands.forEach((c, order) => {
    if (c.pinned) {
      if (q) scored.push({ c, s: PINNED_SCORE, order });
      return;
    }
    const s = fuzzyScore(q, [c.label, c.group, ...(c.keywords ?? [])].join(' '));
    if (s !== null) scored.push({ c, s, order });
  });
  if (!q) return scored.map((r) => r.c).slice(0, limit);

  const groups = new Map<string, { best: number; first: number; items: { c: Command; s: number; order: number }[] }>();
  for (const r of scored) {
    const g = groups.get(r.c.group) ?? { best: -Infinity, first: r.order, items: [] };
    g.best = Math.max(g.best, r.s);
    g.items.push(r);
    groups.set(r.c.group, g);
  }
  return [...groups.values()]
    .sort((a, b) => b.best - a.best || a.first - b.first)
    .flatMap((g) => g.items.sort((a, b) => (a.c.pinned && b.c.pinned ? a.order - b.order : b.s - a.s)).map((r) => r.c))
    .slice(0, limit);
}

/** Subsequence fuzzy match. Higher score = better; null = no match. */
export function fuzzyScore(query: string, text: string): number | null {
  const q = query.toLowerCase().trim();
  if (!q) return 0;
  const t = text.toLowerCase();
  const direct = t.indexOf(q);
  if (direct >= 0) return 1000 - direct * 2 - (t.length - q.length) * 0.1;
  let score = 0;
  let ti = 0;
  let streak = 0;
  for (const ch of q) {
    if (ch === ' ') continue;
    const found = t.indexOf(ch, ti);
    if (found < 0) return null;
    streak = found === ti ? streak + 1 : 0;
    score += 10 + streak * 5 - (found - ti);
    const prev = t[found - 1];
    if (found === 0 || prev === ' ' || prev === '/' || prev === '-' || prev === '#') score += 8;
    ti = found + 1;
  }
  return score;
}

export interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  commands: Command[];
  placeholder?: string;
  /** Called with the query so the host can append async results (e.g. finding search). */
  onQueryChange?: (q: string) => void;
  /** Shows a "searching" row while the host fetches async results. */
  loading?: boolean;
}

export function CommandPalette({ open, onClose, commands, placeholder = 'Type a command or search…', onQueryChange, loading = false }: CommandPaletteProps) {
  const [query, setQuery] = useState('');
  const [active, setActive] = useState(0);
  const dialog = useRef<HTMLDivElement>(null);
  const input = useRef<HTMLInputElement>(null);
  const list = useRef<HTMLUListElement>(null);
  const listId = useId();
  useFocusTrap(dialog, open, input);

  useEffect(() => {
    if (open) {
      setQuery('');
      setActive(0);
    }
  }, [open]);

  useEffect(() => {
    onQueryChange?.(query);
  }, [query, onQueryChange]);

  const results = useMemo(() => rankCommands(commands, query), [commands, query]);

  useEffect(() => {
    setActive((a) => Math.min(a, Math.max(results.length - 1, 0)));
  }, [results.length]);

  useEffect(() => {
    list.current?.querySelector<HTMLElement>(`[data-index="${active}"]`)?.scrollIntoView({ block: 'nearest' });
  }, [active]);

  if (!open) return null;

  const run = (c: Command | undefined) => {
    if (!c) return;
    onClose();
    // let the dialog unmount and restore focus first
    window.setTimeout(c.run, 0);
  };

  const onKey = (e: KeyboardEvent<HTMLDivElement>) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      setActive((a) => (results.length ? (a + 1) % results.length : 0));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setActive((a) => (results.length ? (a - 1 + results.length) % results.length : 0));
    } else if (e.key === 'Enter') {
      e.preventDefault();
      run(results[active]);
    } else if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      onClose();
    }
  };

  let lastGroup = '';

  return createPortal(
    <div className="fixed inset-0 z-[65] flex items-start justify-center p-4 pt-[12vh]">
      <div aria-hidden className="fixed inset-0 animate-ca-fade bg-canvas/80" onClick={onClose} />
      <div
        ref={dialog}
        role="dialog"
        aria-modal="true"
        aria-label="Command palette"
        onKeyDown={onKey}
        className="corner-ticks relative w-full max-w-xl animate-ca-rise overflow-hidden rounded-md border border-line-strong bg-surface-2 shadow-inner-glow"
      >
        <div className="flex h-12 items-center gap-3 border-b border-dashed border-line-strong px-4">
          <Search aria-hidden className="h-4 w-4 text-fg-subtle" />
          <input
            ref={input}
            role="combobox"
            aria-expanded="true"
            aria-controls={listId}
            aria-activedescendant={results[active] ? `${listId}-${results[active].id}` : undefined}
            aria-autocomplete="list"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setActive(0);
            }}
            placeholder={placeholder}
            className="h-full flex-1 bg-transparent font-mono text-sm text-fg placeholder:text-fg-subtle focus:outline-none focus-visible:outline-none"
          />
          <Kbd>esc</Kbd>
        </div>
        <ul ref={list} id={listId} role="listbox" aria-label="Commands" className="max-h-[50vh] overflow-y-auto py-1">
          {results.length === 0 && !loading && <li className="px-4 py-8 text-center font-mono text-xs text-fg-subtle">// no matches for “{query}”</li>}
          {results.map((c, i) => {
            const header = c.group !== lastGroup ? c.group : null;
            lastGroup = c.group;
            return (
              <li key={c.id} role="presentation">
                {header && <div className="label-mono px-4 pb-1 pt-3">{header}</div>}
                <div
                  id={`${listId}-${c.id}`}
                  role="option"
                  aria-selected={i === active}
                  data-index={i}
                  onMouseMove={() => setActive(i)}
                  onClick={() => run(c)}
                  className={cn(
                    'relative mx-1 flex h-9 cursor-pointer items-center gap-3 rounded-sm px-3 text-sm',
                    i === active ? 'bg-surface-3 text-fg' : 'text-fg-muted'
                  )}
                >
                  {i === active && <span aria-hidden className="absolute inset-y-1 left-0 w-0.5 bg-crimson-bright" />}
                  <span className="flex h-4 w-4 items-center justify-center text-fg-subtle [&_svg]:h-4 [&_svg]:w-4">{c.icon}</span>
                  <span className="min-w-0 flex-1 truncate">{c.label}</span>
                  {c.hint && <span className="truncate font-mono text-2xs text-fg-subtle">{c.hint}</span>}
                  {c.shortcut && <KbdCombo keys={c.shortcut} />}
                  {i === active && <CornerDownLeft aria-hidden className="h-3.5 w-3.5 text-fg-subtle" />}
                </div>
              </li>
            );
          })}
          {loading && (
            <li role="presentation" className="flex items-center gap-2 px-4 py-2.5 font-mono text-2xs text-fg-subtle">
              <span aria-hidden className="text-crimson-fg">&gt;</span>
              <span role="status">searching findings…</span>
              <span aria-hidden className="animate-ca-blink">▌</span>
            </li>
          )}
        </ul>
        <div className="flex items-center gap-4 border-t border-dashed border-line-strong px-4 py-2 font-mono text-label uppercase tracking-wider text-fg-subtle">
          <span className="flex items-center gap-1">
            <Kbd>↑</Kbd>
            <Kbd>↓</Kbd> navigate
          </span>
          <span className="flex items-center gap-1">
            <Kbd>↵</Kbd> run
          </span>
          <span className="ml-auto tabular">{results.length} results</span>
        </div>
      </div>
    </div>,
    document.body
  );
}
