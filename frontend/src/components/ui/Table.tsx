import { useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent, type MouseEvent, type ReactNode } from 'react';
import { ArrowDown, ArrowUp, ArrowUpDown } from 'lucide-react';
import { cn } from '../../lib/cn';
import { Checkbox } from './Input';

export type SortDir = 'asc' | 'desc';

export interface Column<T> {
  key: string;
  header: ReactNode;
  /** Cell renderer. */
  cell: (row: T) => ReactNode;
  /** Enables sorting on this column. */
  sortValue?: (row: T) => string | number | null | undefined;
  align?: 'left' | 'right' | 'center';
  /** Tailwind width class, e.g. "w-24". */
  width?: string;
  /** Monospace cells (paths, ids, numbers). */
  mono?: boolean;
  className?: string;
}

export type RowKey = string | number;

export interface TableProps<T> {
  columns: Column<T>[];
  rows: T[];
  rowKey: (row: T) => RowKey;
  /** Accessible table name. */
  label: string;
  /** Selection: controlled set of row keys. */
  selected?: ReadonlySet<RowKey>;
  onSelectedChange?: (next: Set<RowKey>) => void;
  onRowClick?: (row: T) => void;
  /** Highlights the row whose detail is open. */
  activeKey?: RowKey | null;
  empty?: ReactNode;
  initialSort?: { key: string; dir: SortDir };
  /** Max height for the scroll container (sticky header needs one). */
  maxHeight?: string;
  dense?: boolean;
  /**
   * Windowed rendering for long lists: only rows near the viewport are mounted.
   * Rows get a fixed height, so cell content must fit in `rowHeight`. Needs `maxHeight`.
   */
  virtualize?: { rowHeight: number; overscan?: number; threshold?: number };
  className?: string;
}

const ALIGN = { left: 'text-left', right: 'text-right', center: 'text-center' };

/** Tracks the scroll window of a container, throttled to one update per frame. */
function useScrollWindow(enabled: boolean) {
  const ref = useRef<HTMLDivElement>(null);
  const [win, setWin] = useState({ top: 0, height: 800 });
  const frame = useRef<number | null>(null);

  useLayoutEffect(() => {
    const el = ref.current;
    if (!enabled || !el) return;
    const update = () => {
      frame.current = null;
      setWin((w) => (w.top === el.scrollTop && w.height === el.clientHeight ? w : { top: el.scrollTop, height: el.clientHeight }));
    };
    const onScroll = () => {
      if (frame.current === null) frame.current = window.requestAnimationFrame(update);
    };
    update();
    el.addEventListener('scroll', onScroll, { passive: true });
    const ro = new ResizeObserver(onScroll);
    ro.observe(el);
    return () => {
      el.removeEventListener('scroll', onScroll);
      ro.disconnect();
      if (frame.current !== null) window.cancelAnimationFrame(frame.current);
    };
  }, [enabled]);

  return { ref, win };
}

export function Table<T>({
  columns,
  rows,
  rowKey,
  label,
  selected,
  onSelectedChange,
  onRowClick,
  activeKey,
  empty,
  initialSort,
  maxHeight,
  dense = false,
  virtualize,
  className,
}: TableProps<T>) {
  const [sort, setSort] = useState<{ key: string; dir: SortDir } | null>(initialSort ?? null);
  const lastClicked = useRef<number | null>(null);
  const shiftHeld = useRef(false);
  const selectable = Boolean(selected && onSelectedChange);

  const sorted = useMemo(() => {
    if (!sort) return rows;
    const col = columns.find((c) => c.key === sort.key);
    if (!col?.sortValue) return rows;
    const get = col.sortValue;
    const factor = sort.dir === 'asc' ? 1 : -1;
    return [...rows].sort((a, b) => {
      const va = get(a);
      const vb = get(b);
      if (va == null && vb == null) return 0;
      if (va == null) return 1;
      if (vb == null) return -1;
      if (typeof va === 'number' && typeof vb === 'number') return (va - vb) * factor;
      return String(va).localeCompare(String(vb), undefined, { numeric: true }) * factor;
    });
  }, [rows, sort, columns]);

  const toggleSort = (key: string) =>
    setSort((s) => (s?.key !== key ? { key, dir: 'desc' } : s.dir === 'desc' ? { key, dir: 'asc' } : null));

  const keys = sorted.map(rowKey);
  const allSelected = selectable && keys.length > 0 && keys.every((k) => selected!.has(k));
  const someSelected = selectable && !allSelected && keys.some((k) => selected!.has(k));

  const toggleAll = () => {
    if (!onSelectedChange) return;
    onSelectedChange(allSelected ? new Set() : new Set(keys));
  };

  /** Click toggles one row; shift-click selects the range from the last clicked row. */
  const toggleRow = (index: number, shift: boolean) => {
    if (!selected || !onSelectedChange) return;
    const next = new Set(selected);
    const key = keys[index];
    if (shift && lastClicked.current !== null) {
      const [a, b] = [lastClicked.current, index].sort((x, y) => x - y);
      const target = !selected.has(key);
      for (let i = a; i <= b; i++) {
        if (target) next.add(keys[i]);
        else next.delete(keys[i]);
      }
    } else if (next.has(key)) next.delete(key);
    else next.add(key);
    lastClicked.current = index;
    onSelectedChange(next);
  };

  const cellPad = dense ? 'px-3 py-1.5' : 'px-3 py-2.5';

  const virtualOn = Boolean(virtualize) && sorted.length > (virtualize?.threshold ?? 120);
  const { ref: scroller, win } = useScrollWindow(virtualOn);
  const rowH = virtualize?.rowHeight ?? 0;
  const overscan = virtualize?.overscan ?? 12;
  const start = virtualOn ? Math.max(0, Math.floor(win.top / rowH) - overscan) : 0;
  const end = virtualOn ? Math.min(sorted.length, Math.ceil((win.top + win.height) / rowH) + overscan) : sorted.length;
  const colSpan = columns.length + (selectable ? 1 : 0);

  return (
    <div ref={scroller} className={cn('relative overflow-auto rounded-md border border-line', className)} style={{ maxHeight }}>
      <table
        aria-label={label}
        aria-multiselectable={selectable || undefined}
        aria-rowcount={virtualOn ? sorted.length + 1 : undefined}
        className="w-full min-w-[640px] border-collapse text-sm"
      >
        <thead className="sticky top-0 z-[1] bg-surface-1">
          <tr className="border-b border-line-strong">
            {selectable && (
              <th scope="col" className="w-10 px-3 py-2">
                <Checkbox aria-label="Select all rows" checked={allSelected} indeterminate={someSelected} onChange={toggleAll} />
              </th>
            )}
            {columns.map((c) => {
              const active = sort?.key === c.key;
              const ariaSort = active ? (sort!.dir === 'asc' ? 'ascending' : 'descending') : c.sortValue ? 'none' : undefined;
              return (
                <th key={c.key} scope="col" aria-sort={ariaSort} className={cn('label-mono whitespace-nowrap px-3 py-2 font-medium', ALIGN[c.align ?? 'left'], c.width)}>
                  {c.sortValue ? (
                    <button
                      type="button"
                      onClick={() => toggleSort(c.key)}
                      className={cn('inline-flex items-center gap-1 uppercase hover:text-fg', active && 'text-fg')}
                    >
                      {c.header}
                      {active ? (
                        sort!.dir === 'asc' ? <ArrowUp aria-hidden className="h-3 w-3" /> : <ArrowDown aria-hidden className="h-3 w-3" />
                      ) : (
                        <ArrowUpDown aria-hidden className="h-3 w-3 opacity-40" />
                      )}
                    </button>
                  ) : (
                    c.header
                  )}
                </th>
              );
            })}
          </tr>
        </thead>
        <tbody>
          {sorted.length === 0 ? (
            <tr>
              <td colSpan={colSpan} className="p-4">
                {empty ?? <div className="py-10 text-center font-mono text-xs text-fg-subtle">// no rows</div>}
              </td>
            </tr>
          ) : (
            <>
            {start > 0 && (
              <tr aria-hidden style={{ height: start * rowH }}>
                <td colSpan={colSpan} className="p-0" />
              </tr>
            )}
            {sorted.slice(start, end).map((row, offset) => {
              const i = start + offset;
              const k = keys[i];
              const isSelected = selectable && selected!.has(k);
              const isActive = activeKey !== undefined && activeKey === k;
              const onClick = (e: MouseEvent<HTMLTableRowElement>) => {
                if (e.shiftKey && selectable) {
                  e.preventDefault();
                  toggleRow(i, true);
                  return;
                }
                onRowClick?.(row);
              };
              const onKey = (e: KeyboardEvent<HTMLTableRowElement>) => {
                if (e.target !== e.currentTarget) return;
                if (e.key === 'Enter' && onRowClick) {
                  e.preventDefault();
                  onRowClick(row);
                } else if (e.key === ' ' && selectable) {
                  e.preventDefault();
                  toggleRow(i, e.shiftKey);
                } else if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
                  e.preventDefault();
                  const sib = e.key === 'ArrowDown' ? e.currentTarget.nextElementSibling : e.currentTarget.previousElementSibling;
                  if (sib instanceof HTMLElement) sib.focus();
                }
              };
              return (
                <tr
                  key={k}
                  tabIndex={onRowClick || selectable ? 0 : undefined}
                  aria-selected={selectable ? isSelected : undefined}
                  aria-rowindex={virtualOn ? i + 2 : undefined}
                  style={virtualOn ? { height: rowH } : undefined}
                  onClick={onRowClick || selectable ? onClick : undefined}
                  onKeyDown={onRowClick || selectable ? onKey : undefined}
                  className={cn(
                    'group relative border-b border-line transition-colors duration-fast last:border-b-0',
                    (onRowClick || selectable) && 'cursor-pointer focus-visible:outline-offset-[-2px]',
                    isSelected ? 'bg-crimson-bright/[0.07]' : isActive ? 'bg-surface-3' : 'hover:bg-surface-3/60'
                  )}
                >
                  {selectable && (
                    <td className={cn('relative w-10', cellPad)} onClick={(e) => e.stopPropagation()}>
                      <RowBar active={isSelected || isActive} />
                      <Checkbox
                        aria-label={`Select row ${i + 1}`}
                        checked={isSelected}
                        onClick={(e) => {
                          shiftHeld.current = e.shiftKey;
                        }}
                        onChange={() => {
                          toggleRow(i, shiftHeld.current);
                          shiftHeld.current = false;
                        }}
                      />
                    </td>
                  )}
                  {columns.map((c, ci) => (
                    <td key={c.key} className={cn('relative align-middle text-fg', cellPad, ALIGN[c.align ?? 'left'], c.mono && 'whitespace-nowrap font-mono text-xs tabular', c.className)}>
                      {!selectable && ci === 0 && <RowBar active={isActive} />}
                      {c.cell(row)}
                    </td>
                  ))}
                </tr>
              );
            })}
            {end < sorted.length && (
              <tr aria-hidden style={{ height: (sorted.length - end) * rowH }}>
                <td colSpan={colSpan} className="p-0" />
              </tr>
            )}
            </>
          )}
        </tbody>
      </table>
    </div>
  );
}

/** 2px left accent bar, shown on hover/focus/selected. */
function RowBar({ active }: { active: boolean }) {
  return (
    <span
      aria-hidden
      className={cn(
        'absolute inset-y-0 left-0 w-0.5 bg-crimson-bright transition-opacity duration-fast',
        active ? 'opacity-100' : 'opacity-0 group-hover:opacity-100 group-focus-visible:opacity-100'
      )}
    />
  );
}
