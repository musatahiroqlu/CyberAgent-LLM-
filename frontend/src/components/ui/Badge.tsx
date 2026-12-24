import type { HTMLAttributes, ReactNode } from 'react';
import { cn } from '../../lib/cn';
import { severityMeta } from '../../lib/severity';
import { humanizeStatus, statusTone, type StatusTone } from '../../lib/status';
import { SeverityDot } from './SeverityDot';

export type BadgeTone = 'neutral' | 'crimson' | 'emerald' | 'outline';

const TONES: Record<BadgeTone, string> = {
  neutral: 'border-line-strong bg-surface-3 text-fg-muted',
  crimson: 'border-crimson-bright/50 bg-crimson-bright/10 text-crimson-fg',
  emerald: 'border-emerald-bright/50 bg-emerald-bright/10 text-emerald-fg',
  outline: 'border-line-strong bg-transparent text-fg-muted',
};

export interface BadgeProps extends HTMLAttributes<HTMLSpanElement> {
  tone?: BadgeTone;
  icon?: ReactNode;
}

export function Badge({ tone = 'neutral', icon, className, children, ...rest }: BadgeProps) {
  return (
    <span
      className={cn(
        'inline-flex h-5 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-sm border px-1.5 font-mono text-label font-medium uppercase',
        TONES[tone],
        className
      )}
      {...rest}
    >
      {icon}
      {children}
    </span>
  );
}

/** Severity badge: shape + colour + text, readable without colour. */
export function SeverityBadge({ severity, compact = false, className }: { severity: string; compact?: boolean; className?: string }) {
  const meta = severityMeta(severity);
  return (
    <span
      className={cn(
        'inline-flex h-5 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-sm border bg-surface-3/60 px-1.5 font-mono text-label font-semibold uppercase text-fg',
        meta.borderClass,
        className
      )}
    >
      <SeverityDot severity={meta.key} size={9} />
      {compact ? meta.short : meta.label}
    </span>
  );
}

const STATUS_TONE_BADGE: Record<StatusTone, BadgeTone> = {
  live: 'emerald',
  ok: 'emerald',
  risk: 'crimson',
  warn: 'outline',
  idle: 'neutral',
};

export function StatusBadge({ status, className }: { status: string; className?: string }) {
  const tone = statusTone(status);
  return (
    <Badge tone={STATUS_TONE_BADGE[tone]} className={cn(tone === 'warn' && 'border-dashed text-fg', className)}>
      {humanizeStatus(status)}
    </Badge>
  );
}

/** Tool name tag (semgrep, gitleaks…): always neutral so tools never compete with severity colour. */
export function ToolBadge({ tool, className }: { tool: string; className?: string }) {
  return (
    <Badge tone="outline" className={cn('normal-case tracking-normal text-2xs', className)}>
      {tool}
    </Badge>
  );
}
