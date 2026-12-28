import { forwardRef, type ButtonHTMLAttributes, type ReactNode } from 'react';
import { Link, type LinkProps } from 'react-router-dom';
import { cn } from '../../lib/cn';

export type ButtonVariant = 'primary' | 'secondary' | 'ghost' | 'danger';
export type ButtonSize = 'sm' | 'md' | 'lg';

const BASE =
  'lift inline-flex shrink-0 select-none items-center justify-center gap-2 whitespace-nowrap rounded-sm border font-mono font-medium uppercase tracking-wider ' +
  'disabled:pointer-events-none disabled:opacity-45 aria-disabled:pointer-events-none aria-disabled:opacity-45';

const VARIANTS: Record<ButtonVariant, string> = {
  primary: 'border-crimson-bright/70 bg-crimson text-fg-on-accent hover:bg-crimson-bright',
  secondary: 'border-emerald-bright/60 bg-transparent text-emerald-fg hover:border-emerald-bright hover:bg-emerald-bright/10',
  ghost: 'border-transparent bg-transparent text-fg-muted hover:border-line hover:bg-surface-3 hover:text-fg',
  danger: 'border-crimson-bright/60 bg-transparent text-crimson-fg hover:border-crimson-bright hover:bg-crimson-bright/10',
};

const SIZES: Record<ButtonSize, string> = {
  sm: 'h-7 px-2.5 text-2xs [&_svg]:h-3.5 [&_svg]:w-3.5',
  md: 'h-8 px-3 text-xs [&_svg]:h-4 [&_svg]:w-4',
  lg: 'h-10 px-4 text-xs [&_svg]:h-4 [&_svg]:w-4',
};

export function buttonClass(variant: ButtonVariant = 'secondary', size: ButtonSize = 'md', className?: string): string {
  return cn(BASE, VARIANTS[variant], SIZES[size], className);
}

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  loading?: boolean;
  leadingIcon?: ReactNode;
  trailingIcon?: ReactNode;
}

export const Button = forwardRef<HTMLButtonElement, ButtonProps>(function Button(
  { variant = 'secondary', size = 'md', loading = false, leadingIcon, trailingIcon, className, children, disabled, type = 'button', ...rest },
  ref
) {
  return (
    <button
      ref={ref}
      type={type}
      className={buttonClass(variant, size, className)}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      {...rest}
    >
      {loading ? <span aria-hidden className="animate-ca-blink">▌</span> : leadingIcon}
      {children}
      {trailingIcon}
    </button>
  );
});

export interface ButtonLinkProps extends LinkProps {
  variant?: ButtonVariant;
  size?: ButtonSize;
  leadingIcon?: ReactNode;
}

/** A router link styled as a button (navigation keeps link semantics). */
export function ButtonLink({ variant = 'secondary', size = 'md', leadingIcon, className, children, ...rest }: ButtonLinkProps) {
  return (
    <Link className={buttonClass(variant, size, typeof className === 'string' ? className : undefined)} {...rest}>
      {leadingIcon}
      {children}
    </Link>
  );
}

export interface IconButtonProps extends Omit<ButtonHTMLAttributes<HTMLButtonElement>, 'aria-label'> {
  /** Required: the accessible name, also shown as the native tooltip. */
  label: string;
  variant?: ButtonVariant;
  size?: ButtonSize;
  icon: ReactNode;
  pressed?: boolean;
}

const ICON_SIZES: Record<ButtonSize, string> = {
  sm: 'h-7 w-7 [&_svg]:h-3.5 [&_svg]:w-3.5',
  md: 'h-8 w-8 [&_svg]:h-4 [&_svg]:w-4',
  lg: 'h-10 w-10 [&_svg]:h-4 [&_svg]:w-4',
};

export const IconButton = forwardRef<HTMLButtonElement, IconButtonProps>(function IconButton(
  { label, variant = 'ghost', size = 'md', icon, pressed, className, type = 'button', title, ...rest },
  ref
) {
  return (
    <button
      ref={ref}
      type={type}
      aria-label={label}
      aria-pressed={pressed}
      title={title ?? label}
      className={cn(BASE, VARIANTS[variant], ICON_SIZES[size], 'px-0', pressed && 'border-line-strong bg-surface-3 text-fg', className)}
      {...rest}
    >
      {icon}
    </button>
  );
});
