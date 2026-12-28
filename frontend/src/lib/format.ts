/** Formatting helpers shared by every page. Monospace-friendly, English only. */

export function scanCode(id: number): string {
  return `SCN-${String(id).padStart(4, '0')}`;
}

export function findingCode(id: number): string {
  return `F-${String(id).padStart(4, '0')}`;
}

/** External-scan findings have their own id space, shown with an X prefix. */
export function externalFindingCode(id: number): string {
  return `XF-${String(id).padStart(4, '0')}`;
}

export function externalRunCode(id: number): string {
  return `EXT-${String(id).padStart(4, '0')}`;
}

export function formatDuration(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined || !Number.isFinite(seconds)) return '—';
  if (seconds < 1) return `${Math.round(seconds * 1000)}ms`;
  if (seconds < 60) return `${seconds.toFixed(seconds < 10 ? 1 : 0)}s`;
  const m = Math.floor(seconds / 60);
  const s = Math.round(seconds % 60);
  if (m < 60) return `${m}m ${String(s).padStart(2, '0')}s`;
  const h = Math.floor(m / 60);
  return `${h}h ${String(m % 60).padStart(2, '0')}m`;
}

export function parseDate(value: string | null | undefined): Date | null {
  if (!value) return null;
  // Backend timestamps are UTC without a zone suffix.
  const iso = /[zZ]|[+-]\d\d:?\d\d$/.test(value) ? value : `${value}Z`;
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? null : d;
}

export function relativeTime(value: string | null | undefined, now: Date = new Date()): string {
  const d = parseDate(value);
  if (!d) return '—';
  const diff = Math.round((now.getTime() - d.getTime()) / 1000);
  if (diff < 45) return 'just now';
  if (diff < 3600) return `${Math.round(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.round(diff / 3600)}h ago`;
  if (diff < 86400 * 30) return `${Math.round(diff / 86400)}d ago`;
  return d.toISOString().slice(0, 10);
}

export function absoluteTime(value: string | null | undefined): string {
  const d = parseDate(value);
  if (!d) return '—';
  return `${d.toISOString().slice(0, 10)} ${d.toTimeString().slice(0, 8)}`;
}

export function formatLocation(location: string, line: number | null | undefined): string {
  return line ? `${location}:${line}` : location;
}

export function errorMessage(e: unknown, fallback = 'Something went wrong'): string {
  if (e instanceof Error && e.message) return e.message;
  if (typeof e === 'string' && e) return e;
  return fallback;
}

export function plural(n: number, one: string, many = `${one}s`): string {
  return `${n} ${n === 1 ? one : many}`;
}
