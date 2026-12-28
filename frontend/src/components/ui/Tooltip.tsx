import { cloneElement, isValidElement, useId, useRef, useState, type ReactElement, type ReactNode } from 'react';
import { cn } from '../../lib/cn';

export interface TooltipProps {
  content: ReactNode;
  /** A single focusable element. It receives aria-describedby. */
  children: ReactElement;
  side?: 'top' | 'bottom' | 'left' | 'right';
  /** For top/bottom: anchor the bubble to the trigger's start, centre or end (use end near the right edge). */
  align?: 'start' | 'center' | 'end';
  delay?: number;
  className?: string;
}

const SIDE: Record<NonNullable<TooltipProps['side']>, string> = {
  top: 'bottom-full mb-2',
  bottom: 'top-full mt-2',
  left: 'right-full top-1/2 mr-2 -translate-y-1/2',
  right: 'left-full top-1/2 ml-2 -translate-y-1/2',
};

const ALIGN = { start: 'left-0', center: 'left-1/2 -translate-x-1/2', end: 'right-0' };

/** Hover + focus tooltip. Escape dismisses it (WCAG 1.4.13). */
export function Tooltip({ content, children, side = 'bottom', align = 'center', delay = 250, className }: TooltipProps) {
  const id = useId();
  const [open, setOpen] = useState(false);
  const timer = useRef<number | undefined>(undefined);

  const show = () => {
    window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => setOpen(true), delay);
  };
  const hide = () => {
    window.clearTimeout(timer.current);
    setOpen(false);
  };

  if (!isValidElement<Record<string, unknown>>(children)) return children;

  return (
    <span
      className="relative inline-flex"
      onMouseEnter={show}
      onMouseLeave={hide}
      onFocus={show}
      onBlur={hide}
      onKeyDown={(e) => {
        if (e.key === 'Escape' && open) {
          e.stopPropagation();
          hide();
        }
      }}
    >
      {cloneElement(children, { 'aria-describedby': open ? id : undefined })}
      <span
        role="tooltip"
        id={id}
        className={cn(
          'pointer-events-none absolute z-50 w-max max-w-xs rounded-sm border border-line-strong bg-surface-3 px-2 py-1.5 font-mono text-2xs leading-snug text-fg shadow-inner-glow',
          SIDE[side],
          (side === 'top' || side === 'bottom') && ALIGN[align],
          // hidden (not just invisible) so a closed tooltip never widens the page
          open ? 'animate-ca-fade' : 'hidden',
          className
        )}
      >
        {content}
      </span>
    </span>
  );
}
