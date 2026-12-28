import {
  forwardRef,
  useId,
  type InputHTMLAttributes,
  type ReactNode,
  type SelectHTMLAttributes,
  type TextareaHTMLAttributes,
} from 'react';
import { Check, ChevronDown, Minus } from 'lucide-react';
import { cn } from '../../lib/cn';

const CONTROL =
  'w-full rounded-sm border border-line-strong bg-surface-1 text-sm text-fg placeholder:text-fg-subtle ' +
  'transition-colors duration-fast hover:border-fg-subtle focus:border-crimson-fg focus:outline-none focus-visible:outline-none ' +
  'focus-visible:ring-2 focus-visible:ring-crimson-fg/40 disabled:cursor-not-allowed disabled:opacity-50 aria-[invalid=true]:border-crimson-bright';

export const Input = forwardRef<HTMLInputElement, InputHTMLAttributes<HTMLInputElement>>(function Input({ className, ...rest }, ref) {
  return <input ref={ref} className={cn(CONTROL, 'h-8 px-2.5', className)} {...rest} />;
});

export const Textarea = forwardRef<HTMLTextAreaElement, TextareaHTMLAttributes<HTMLTextAreaElement>>(function Textarea(
  { className, ...rest },
  ref
) {
  return <textarea ref={ref} className={cn(CONTROL, 'min-h-20 px-2.5 py-2 leading-relaxed', className)} {...rest} />;
});

export const Select = forwardRef<HTMLSelectElement, SelectHTMLAttributes<HTMLSelectElement>>(function Select(
  { className, children, ...rest },
  ref
) {
  return (
    <span className="relative inline-flex w-full">
      <select ref={ref} className={cn(CONTROL, 'h-8 appearance-none pl-2.5 pr-8 font-mono text-xs', className)} {...rest}>
        {children}
      </select>
      <ChevronDown aria-hidden className="pointer-events-none absolute right-2 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-fg-subtle" />
    </span>
  );
});

export interface CheckboxProps extends Omit<InputHTMLAttributes<HTMLInputElement>, 'type'> {
  label?: ReactNode;
  indeterminate?: boolean;
}

/** Square checkbox with a native input underneath (keyboard + screen reader behaviour for free). */
export const Checkbox = forwardRef<HTMLInputElement, CheckboxProps>(function Checkbox(
  { label, indeterminate = false, className, checked, id, ...rest },
  ref
) {
  const autoId = useId();
  const inputId = id ?? autoId;
  return (
    <label htmlFor={inputId} className={cn('inline-flex cursor-pointer items-center gap-2 text-sm text-fg', rest.disabled && 'cursor-not-allowed opacity-50', className)}>
      <span className="relative inline-flex h-4 w-4 shrink-0">
        <input
          ref={(node) => {
            if (node) node.indeterminate = indeterminate;
            if (typeof ref === 'function') ref(node);
            else if (ref) ref.current = node;
          }}
          id={inputId}
          type="checkbox"
          checked={checked}
          aria-checked={indeterminate ? 'mixed' : undefined}
          className="peer absolute inset-0 h-4 w-4 cursor-[inherit] appearance-none rounded-sm border border-line-strong bg-surface-1 transition-colors duration-fast checked:border-crimson-bright checked:bg-crimson hover:border-fg-subtle focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-crimson-fg"
          {...rest}
        />
        {indeterminate ? (
          <Minus aria-hidden className="pointer-events-none absolute inset-0 m-auto h-3 w-3 text-fg" strokeWidth={3} />
        ) : (
          <Check aria-hidden className="pointer-events-none absolute inset-0 m-auto h-3 w-3 text-fg-on-accent opacity-0 peer-checked:opacity-100" strokeWidth={3} />
        )}
      </span>
      {label && <span className="select-none">{label}</span>}
    </label>
  );
});

export interface FieldProps {
  label: ReactNode;
  hint?: ReactNode;
  error?: ReactNode;
  /** Render-prop receives the id to put on the control, plus describedby ids. */
  children: (ids: { id: string; describedBy: string | undefined; invalid: boolean }) => ReactNode;
  className?: string;
}

export function Field({ label, hint, error, children, className }: FieldProps) {
  const id = useId();
  const hintId = hint ? `${id}-hint` : undefined;
  const errId = error ? `${id}-err` : undefined;
  const describedBy = [hintId, errId].filter(Boolean).join(' ') || undefined;
  return (
    <div className={cn('flex flex-col gap-1.5', className)}>
      <label htmlFor={id} className="label-mono">
        {label}
      </label>
      {children({ id, describedBy, invalid: Boolean(error) })}
      {hint && !error && (
        <p id={hintId} className="text-xs text-fg-subtle">
          {hint}
        </p>
      )}
      {error && (
        <p id={errId} role="alert" className="font-mono text-xs text-crimson-fg">
          ! {error}
        </p>
      )}
    </div>
  );
}
