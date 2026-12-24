/**
 * Legacy entry point kept so pages that are not migrated yet keep compiling.
 * New code imports from './index' instead. Removed once step 3 has moved every page.
 */
import type { ReactNode } from 'react';
import { PageHeader as NewPageHeader } from './PageHeader';

export { SeverityBadge, StatusBadge } from './Badge';

/** Hex mirror of the dark-theme severity tokens, for Recharts fills on legacy pages. */
export const SEVERITY_COLORS: Record<string, string> = {
  Critical: '#B3243F',
  High: '#D9642A',
  Medium: '#C9A227',
  Low: '#3B82A0',
  Informational: '#6B7280',
};

export function PageHeader({ title, subtitle, actions }: { title: string; subtitle?: string; actions?: ReactNode }) {
  return <NewPageHeader title={title} description={subtitle} actions={actions} />;
}
