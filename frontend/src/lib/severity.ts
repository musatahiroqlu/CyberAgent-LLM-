import type { Severity } from '../types';

export type SeverityShape = 'diamond' | 'triangle' | 'square' | 'circle' | 'dot';

export interface SeverityMeta {
  key: Severity;
  label: string;
  short: string;
  shape: SeverityShape;
  /** Tailwind text-colour class (used as currentColor for the shape). */
  textClass: string;
  /** Tailwind border class for tinted badges. */
  borderClass: string;
  /** CSS custom property holding the colour channels. */
  cssVar: string;
  rank: number;
}

export const SEVERITIES: SeverityMeta[] = [
  { key: 'Critical', label: 'Critical', short: 'CRIT', shape: 'diamond', textClass: 'text-sev-critical', borderClass: 'border-sev-critical/50', cssVar: '--sev-critical', rank: 4 },
  { key: 'High', label: 'High', short: 'HIGH', shape: 'triangle', textClass: 'text-sev-high', borderClass: 'border-sev-high/50', cssVar: '--sev-high', rank: 3 },
  { key: 'Medium', label: 'Medium', short: 'MED', shape: 'square', textClass: 'text-sev-medium', borderClass: 'border-sev-medium/50', cssVar: '--sev-medium', rank: 2 },
  { key: 'Low', label: 'Low', short: 'LOW', shape: 'circle', textClass: 'text-sev-low', borderClass: 'border-sev-low/50', cssVar: '--sev-low', rank: 1 },
  { key: 'Informational', label: 'Info', short: 'INFO', shape: 'dot', textClass: 'text-sev-info', borderClass: 'border-sev-info/50', cssVar: '--sev-info', rank: 0 },
];

const BY_KEY = new Map<string, SeverityMeta>(SEVERITIES.map((s) => [s.key.toLowerCase(), s]));
BY_KEY.set('info', SEVERITIES[4]);

export function severityMeta(severity: string | null | undefined): SeverityMeta {
  return BY_KEY.get((severity ?? '').toLowerCase()) ?? SEVERITIES[4];
}

/** Resolve a token to a concrete rgb() string, for libraries that cannot read CSS variables (Recharts). */
export function readCssColor(cssVar: string, alpha = 1): string {
  if (typeof window === 'undefined') return 'currentColor';
  const raw = getComputedStyle(document.documentElement).getPropertyValue(cssVar).trim();
  if (!raw) return 'currentColor';
  return alpha === 1 ? `rgb(${raw})` : `rgb(${raw} / ${alpha})`;
}
