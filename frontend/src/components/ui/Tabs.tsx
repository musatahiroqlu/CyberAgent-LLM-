import { useId, useRef, type KeyboardEvent, type ReactNode } from 'react';
import { cn } from '../../lib/cn';

export interface TabItem<T extends string> {
  id: T;
  label: ReactNode;
  count?: number;
  disabled?: boolean;
}

export interface TabsProps<T extends string> {
  items: TabItem<T>[];
  value: T;
  onChange: (id: T) => void;
  label: string;
  className?: string;
}

/** WAI-ARIA tabs (automatic activation). Pair with <TabPanel> using the same idPrefix. */
export function Tabs<T extends string>({ items, value, onChange, label, className }: TabsProps<T>) {
  const prefix = useId();
  const refs = useRef<(HTMLButtonElement | null)[]>([]);

  const move = (e: KeyboardEvent<HTMLButtonElement>, index: number) => {
    const enabled = items.map((it, i) => (it.disabled ? -1 : i)).filter((i) => i >= 0);
    const pos = enabled.indexOf(index);
    let next: number | undefined;
    if (e.key === 'ArrowRight') next = enabled[(pos + 1) % enabled.length];
    else if (e.key === 'ArrowLeft') next = enabled[(pos - 1 + enabled.length) % enabled.length];
    else if (e.key === 'Home') next = enabled[0];
    else if (e.key === 'End') next = enabled[enabled.length - 1];
    if (next === undefined) return;
    e.preventDefault();
    refs.current[next]?.focus();
    onChange(items[next].id);
  };

  return (
    <div role="tablist" aria-label={label} className={cn('flex items-end gap-0 border-b border-line', className)}>
      {items.map((it, i) => {
        const selected = it.id === value;
        return (
          <button
            key={it.id}
            ref={(el) => {
              refs.current[i] = el;
            }}
            id={`${prefix}-tab-${it.id}`}
            role="tab"
            type="button"
            aria-selected={selected}
            aria-controls={tabPanelId(it.id)}
            tabIndex={selected ? 0 : -1}
            disabled={it.disabled}
            onClick={() => onChange(it.id)}
            onKeyDown={(e) => move(e, i)}
            className={cn(
              '-mb-px inline-flex h-9 items-center gap-2 border-b-2 px-3 font-mono text-xs uppercase tracking-wider transition-colors duration-fast disabled:opacity-40',
              selected ? 'border-crimson-bright text-fg' : 'border-transparent text-fg-subtle hover:text-fg'
            )}
          >
            {it.label}
            {it.count !== undefined && <span className="tabular text-fg-subtle">[{it.count}]</span>}
          </button>
        );
      })}
    </div>
  );
}

export const tabPanelId = (id: string) => `tabpanel-${id}`;

export function TabPanel({ id, active, children, className }: { id: string; active: boolean; children: ReactNode; className?: string }) {
  if (!active) return null;
  return (
    <div role="tabpanel" id={tabPanelId(id)} tabIndex={0} className={cn('focus-visible:outline-offset-4', className)}>
      {children}
    </div>
  );
}
