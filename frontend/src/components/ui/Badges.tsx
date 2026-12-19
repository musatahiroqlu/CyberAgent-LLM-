import React from 'react';
import { clsx } from 'clsx';

export const SEVERITY_COLORS: Record<string, string> = {
  Critical: '#ef4444',
  High: '#f97316',
  Medium: '#eab308',
  Low: '#38bdf8',
  Informational: '#94a3b8',
};

export function SeverityBadge({ severity }: { severity: string }) {
  const styles: Record<string, string> = {
    Critical: 'bg-red-500/15 text-red-400 border-red-500/30',
    High: 'bg-orange-500/15 text-orange-400 border-orange-500/30',
    Medium: 'bg-yellow-500/15 text-yellow-400 border-yellow-500/30',
    Low: 'bg-sky-500/15 text-sky-400 border-sky-500/30',
    Informational: 'bg-slate-500/15 text-slate-400 border-slate-500/30',
  };
  return (
    <span
      className={clsx(
        'inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] font-semibold uppercase tracking-wide',
        styles[severity] || styles.Informational
      )}
    >
      {severity}
    </span>
  );
}

export function StatusBadge({ status }: { status: string }) {
  const styles: Record<string, string> = {
    completed: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
    available: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
    fixed: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
    verified_fixed: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
    passed_fixed: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
    applied: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
    running: 'bg-violet-500/15 text-violet-300 border-violet-500/30',
    in_remediation: 'bg-violet-500/15 text-violet-300 border-violet-500/30',
    proposed: 'bg-sky-500/15 text-sky-400 border-sky-500/30',
    pending: 'bg-slate-500/15 text-slate-400 border-slate-500/30',
    skipped: 'bg-slate-500/15 text-slate-400 border-slate-500/30',
    partial: 'bg-yellow-500/15 text-yellow-400 border-yellow-500/30',
    requires_elevation: 'bg-yellow-500/15 text-yellow-400 border-yellow-500/30',
    failed: 'bg-red-500/15 text-red-400 border-red-500/30',
    error: 'bg-red-500/15 text-red-400 border-red-500/30',
    still_present: 'bg-orange-500/15 text-orange-400 border-orange-500/30',
    verified_present: 'bg-orange-500/15 text-orange-400 border-orange-500/30',
    rejected: 'bg-slate-500/15 text-slate-400 border-slate-500/30',
    rolled_back: 'bg-amber-500/15 text-amber-400 border-amber-500/30',
    missing: 'bg-slate-500/15 text-slate-400 border-slate-500/30',
    open: 'bg-orange-500/15 text-orange-300 border-orange-500/30',
    confirmed: 'bg-red-500/15 text-red-300 border-red-500/30',
  };
  return (
    <span
      className={clsx(
        'inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-medium capitalize',
        styles[status] || 'bg-slate-500/15 text-slate-400 border-slate-500/30'
      )}
    >
      {status.replace(/_/g, ' ')}
    </span>
  );
}

export function PageHeader({
  title,
  subtitle,
  actions,
}: {
  title: string;
  subtitle?: string;
  actions?: React.ReactNode;
}) {
  return (
    <div className="mb-6 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-foreground">{title}</h1>
        {subtitle && <p className="mt-1 text-sm text-muted">{subtitle}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}
