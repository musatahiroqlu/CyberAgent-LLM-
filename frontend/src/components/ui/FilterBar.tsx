import type { ReactNode } from 'react';
import { X } from 'lucide-react';
import { cn } from '../../lib/cn';

export interface FilterBarProps {
  children: ReactNode;
  /** Number of active filters; shows a "clear" control when > 0. */
  activeCount?: number;
  onClear?: () => void;
  /** Right-aligned slot (result count, view toggles). */
  trailing?: ReactNode;
  className?: string;
}

export function FilterBar({ children, activeCount = 0, onClear, trailing, className }: FilterBarProps) {
  return (
    <div
      role="toolbar"
      aria-label="Filters"
      className={cn('flex flex-wrap items-center gap-2 rounded-md border border-line bg-surface-1 p-2', className)}
    >
      <span className="label-mono hidden px-1 sm:inline" aria-hidden>
        filter&gt;
      </span>
      {children}
      {activeCount > 0 && onClear && (
        <button
          type="button"
          onClick={onClear}
          className="inline-flex h-7 items-center gap-1 rounded-sm px-2 font-mono text-2xs uppercase tracking-wider text-fg-muted hover:bg-surface-3 hover:text-fg"
        >
          <X aria-hidden className="h-3 w-3" />
          Clear {activeCount}
        </button>
      )}
      {trailing && <div className="ml-auto flex items-center gap-2">{trailing}</div>}
    </div>
  );
}

export interface FilterChipOption<T extends string> {
  value: T;
  label: ReactNode;
}

export interface FilterChipsProps<T extends string> {
  label: string;
  options: FilterChipOption<T>[];
  selected: T[];
  onChange: (next: T[]) => void;
}

/** Multi-select toggle group (e.g. severity). Each chip is a toggle button. */
export function FilterChips<T extends string>({ label, options, selected, onChange }: FilterChipsProps<T>) {
  const toggle = (v: T) => onChange(selected.includes(v) ? selected.filter((s) => s !== v) : [...selected, v]);
  return (
    <div role="group" aria-label={label} className="inline-flex items-center rounded-sm border border-line-strong">
      {options.map((o, i) => {
        const on = selected.includes(o.value);
        return (
          <button
            key={o.value}
            type="button"
            aria-pressed={on}
            onClick={() => toggle(o.value)}
            className={cn(
              'inline-flex h-7 items-center gap-1.5 px-2 font-mono text-2xs uppercase tracking-wider transition-colors duration-fast',
              i > 0 && 'border-l border-line-strong',
              on ? 'bg-surface-3 text-fg' : 'text-fg-subtle hover:text-fg'
            )}
          >
            {o.label}
          </button>
        );
      })}
    </div>
  );
}
