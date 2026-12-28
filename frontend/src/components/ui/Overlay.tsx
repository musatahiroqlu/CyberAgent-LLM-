import { useEffect, useId, useRef, type ReactNode, type RefObject } from 'react';
import { createPortal } from 'react-dom';
import { X } from 'lucide-react';
import { cn } from '../../lib/cn';
import { useFocusTrap } from '../../lib/hooks/useFocusTrap';
import { IconButton } from './Button';

function useEscape(open: boolean, onClose: () => void) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.stopPropagation();
        onClose();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);
}

function useScrollLock(open: boolean) {
  useEffect(() => {
    if (!open) return;
    const prev = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    return () => {
      document.body.style.overflow = prev;
    };
  }, [open]);
}

interface OverlayBaseProps {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  eyebrow?: ReactNode;
  description?: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  initialFocus?: RefObject<HTMLElement>;
}

export interface ModalProps extends OverlayBaseProps {
  size?: 'sm' | 'md' | 'lg';
  /** Destructive confirmations get a crimson top rule. */
  tone?: 'neutral' | 'danger';
}

const MODAL_SIZE = { sm: 'max-w-md', md: 'max-w-xl', lg: 'max-w-3xl' };

export function Modal({ open, onClose, title, eyebrow, description, children, footer, initialFocus, size = 'md', tone = 'neutral' }: ModalProps) {
  const ref = useRef<HTMLDivElement>(null);
  const titleId = useId();
  const descId = useId();
  useEscape(open, onClose);
  useScrollLock(open);
  useFocusTrap(ref, open, initialFocus);
  if (!open) return null;

  return createPortal(
    <div className="fixed inset-0 z-[60] flex items-start justify-center overflow-y-auto p-4 pt-[10vh]">
      <div aria-hidden className="fixed inset-0 animate-ca-fade bg-canvas/80" onClick={onClose} />
      <div
        ref={ref}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={description ? descId : undefined}
        tabIndex={-1}
        className={cn(
          'corner-ticks relative w-full animate-ca-rise rounded-md border border-line-strong bg-surface-2 shadow-inner-glow focus-visible:outline-none',
          tone === 'danger' && 'border-t-2 border-t-crimson-bright',
          MODAL_SIZE[size]
        )}
      >
        <header className="flex items-start justify-between gap-4 border-b border-dashed border-line-strong px-5 py-4">
          <div className="min-w-0">
            {eyebrow && <div className="label-mono mb-1">{eyebrow}</div>}
            <h2 id={titleId} className="font-mono text-md font-semibold text-fg">
              {title}
            </h2>
            {description && (
              <p id={descId} className="mt-1 text-sm text-fg-muted">
                {description}
              </p>
            )}
          </div>
          <IconButton label="Close dialog" icon={<X />} size="sm" onClick={onClose} />
        </header>
        <div className="px-5 py-4">{children}</div>
        {footer && <footer className="flex flex-wrap items-center justify-end gap-2 border-t border-dashed border-line-strong px-5 py-3">{footer}</footer>}
      </div>
    </div>,
    document.body
  );
}

export interface DrawerProps extends OverlayBaseProps {
  side?: 'right' | 'left';
  width?: 'md' | 'lg' | 'xl';
  /** Non-modal drawers leave the page interactive (e.g. findings detail next to the table). */
  modal?: boolean;
}

const DRAWER_W = { md: 'w-[min(420px,100vw)]', lg: 'w-[min(560px,100vw)]', xl: 'w-[min(720px,100vw)]' };

export function Drawer({ open, onClose, title, eyebrow, description, children, footer, initialFocus, side = 'right', width = 'lg', modal = true }: DrawerProps) {
  const ref = useRef<HTMLDivElement>(null);
  const titleId = useId();
  useEscape(open, onClose);
  useScrollLock(open && modal);
  useFocusTrap(ref, open && modal, initialFocus);
  useEffect(() => {
    if (open && !modal) ref.current?.focus({ preventScroll: true });
  }, [open, modal]);
  if (!open) return null;

  return createPortal(
    <div className={cn('fixed inset-0 z-[55] flex', side === 'right' ? 'justify-end' : 'justify-start', !modal && 'pointer-events-none')}>
      {modal && <div aria-hidden className="fixed inset-0 animate-ca-fade bg-canvas/70" onClick={onClose} />}
      <div
        ref={ref}
        role="dialog"
        aria-modal={modal}
        aria-labelledby={titleId}
        tabIndex={-1}
        className={cn(
          'pointer-events-auto relative flex h-full flex-col border-line-strong bg-surface-2 shadow-inner-glow focus-visible:outline-none',
          side === 'right' ? 'animate-ca-slide-in-right border-l' : 'border-r',
          DRAWER_W[width]
        )}
      >
        <header className="flex items-start justify-between gap-4 border-b border-dashed border-line-strong px-5 py-4">
          <div className="min-w-0">
            {eyebrow && <div className="label-mono mb-1">{eyebrow}</div>}
            <h2 id={titleId} className="font-mono text-md font-semibold text-fg">
              {title}
            </h2>
            {description && <p className="mt-1 text-sm text-fg-muted">{description}</p>}
          </div>
          <IconButton label="Close panel" icon={<X />} size="sm" onClick={onClose} />
        </header>
        <div className="min-h-0 flex-1 overflow-y-auto px-5 py-4">{children}</div>
        {footer && <footer className="flex flex-wrap items-center gap-2 border-t border-dashed border-line-strong px-5 py-3">{footer}</footer>}
      </div>
    </div>,
    document.body
  );
}
