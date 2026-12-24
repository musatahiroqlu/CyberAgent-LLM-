import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { CheckSquare, Info, OctagonAlert, X } from 'lucide-react';
import { cn } from '../../lib/cn';

export type ToastTone = 'info' | 'success' | 'error';

export interface ToastInput {
  message: ReactNode;
  title?: ReactNode;
  tone?: ToastTone;
  /** ms; 0 keeps it until dismissed. Errors default to sticky. */
  duration?: number;
}

interface ToastItem extends Required<Omit<ToastInput, 'title'>> {
  id: number;
  title?: ReactNode;
}

interface ToastContextValue {
  toast: (t: ToastInput) => number;
  dismiss: (id: number) => void;
}

const ToastContext = createContext<ToastContextValue | null>(null);

const ICON: Record<ToastTone, ReactNode> = {
  info: <Info aria-hidden className="h-4 w-4 text-fg-muted" />,
  success: <CheckSquare aria-hidden className="h-4 w-4 text-emerald-fg" />,
  error: <OctagonAlert aria-hidden className="h-4 w-4 text-crimson-fg" />,
};

const BAR: Record<ToastTone, string> = {
  info: 'bg-fg-subtle',
  success: 'bg-emerald-bright',
  error: 'bg-crimson-bright',
};

function ToastView({ item, onDismiss }: { item: ToastItem; onDismiss: (id: number) => void }) {
  useEffect(() => {
    if (item.duration <= 0) return;
    const t = window.setTimeout(() => onDismiss(item.id), item.duration);
    return () => window.clearTimeout(t);
  }, [item, onDismiss]);

  return (
    <li
      role={item.tone === 'error' ? 'alert' : 'status'}
      className="relative flex w-[min(380px,calc(100vw-2rem))] animate-ca-rise items-start gap-3 overflow-hidden rounded-sm border border-line-strong bg-surface-3 py-2.5 pl-4 pr-2 font-mono shadow-inner-glow"
    >
      <span aria-hidden className={cn('absolute inset-y-0 left-0 w-0.5', BAR[item.tone])} />
      <span className="mt-0.5">{ICON[item.tone]}</span>
      <div className="min-w-0 flex-1">
        {item.title && <div className="text-xs font-semibold uppercase tracking-wider text-fg">{item.title}</div>}
        <div className="break-words text-xs text-fg-muted">{item.message}</div>
      </div>
      <button
        type="button"
        aria-label="Dismiss notification"
        onClick={() => onDismiss(item.id)}
        className="flex h-6 w-6 shrink-0 items-center justify-center rounded-sm text-fg-subtle hover:bg-surface-2 hover:text-fg"
      >
        <X className="h-3.5 w-3.5" />
      </button>
    </li>
  );
}

export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<ToastItem[]>([]);
  const seq = useRef(0);

  const dismiss = useCallback((id: number) => setItems((list) => list.filter((t) => t.id !== id)), []);
  const toast = useCallback((t: ToastInput) => {
    seq.current += 1;
    const id = seq.current;
    const tone = t.tone ?? 'info';
    const duration = t.duration ?? (tone === 'error' ? 0 : 4500);
    setItems((list) => [...list.slice(-4), { id, tone, duration, message: t.message, title: t.title }]);
    return id;
  }, []);

  const value = useMemo(() => ({ toast, dismiss }), [toast, dismiss]);

  return (
    <ToastContext.Provider value={value}>
      {children}
      {createPortal(
        <ol aria-label="Notifications" className="pointer-events-none fixed bottom-4 right-4 z-[70] flex flex-col items-end gap-2 [&>li]:pointer-events-auto">
          {items.map((t) => (
            <ToastView key={t.id} item={t} onDismiss={dismiss} />
          ))}
        </ol>,
        document.body
      )}
    </ToastContext.Provider>
  );
}

export function useToast(): ToastContextValue {
  const ctx = useContext(ToastContext);
  if (!ctx) throw new Error('useToast must be used inside <ToastProvider>');
  return ctx;
}
