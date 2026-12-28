import { useId } from 'react';
import { cn } from '../../lib/cn';

export interface SparklineProps {
  data: number[];
  width?: number;
  height?: number;
  tone?: 'crimson' | 'emerald' | 'neutral';
  /** Accessible summary, e.g. "Findings over last 10 scans, trending down". */
  label: string;
  className?: string;
}

const STROKE = {
  crimson: 'text-crimson-bright',
  emerald: 'text-emerald-bright',
  neutral: 'text-fg-subtle',
};

/** Tiny inline SVG trend line. Pure SVG: no chart library needed. */
export function Sparkline({ data, width = 96, height = 28, tone = 'neutral', label, className }: SparklineProps) {
  const gid = useId();
  if (data.length < 2) {
    return (
      <svg width={width} height={height} role="img" aria-label={`${label}: not enough data`} className={cn('text-line-strong', className)}>
        <line x1="0" x2={width} y1={height / 2} y2={height / 2} stroke="currentColor" strokeDasharray="2 3" />
      </svg>
    );
  }
  const min = Math.min(...data);
  const max = Math.max(...data);
  const span = max - min || 1;
  const pad = 2;
  const step = (width - pad * 2) / (data.length - 1);
  const pts = data.map((d, i) => [pad + i * step, pad + (height - pad * 2) * (1 - (d - min) / span)] as const);
  const line = pts.map(([x, y], i) => `${i === 0 ? 'M' : 'L'}${x.toFixed(1)},${y.toFixed(1)}`).join(' ');
  const area = `${line} L${pts[pts.length - 1][0].toFixed(1)},${height} L${pts[0][0].toFixed(1)},${height} Z`;
  const [lx, ly] = pts[pts.length - 1];

  return (
    <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`} role="img" aria-label={label} className={cn(STROKE[tone], className)}>
      <defs>
        <linearGradient id={gid} x1="0" x2="0" y1="0" y2="1">
          <stop offset="0%" stopColor="currentColor" stopOpacity="0.18" />
          <stop offset="100%" stopColor="currentColor" stopOpacity="0" />
        </linearGradient>
      </defs>
      <path d={area} fill={`url(#${gid})`} />
      <path d={line} fill="none" stroke="currentColor" strokeWidth="1.25" strokeLinejoin="round" strokeLinecap="square" />
      <rect x={lx - 1.5} y={ly - 1.5} width="3" height="3" fill="currentColor" />
    </svg>
  );
}

/** Trend arrow with delta. `goodWhen` decides colour: fewer findings is good, more scans is neutral. */
export function Trend({ delta, goodWhen = 'down', suffix = '' }: { delta: number; goodWhen?: 'up' | 'down' | 'none'; suffix?: string }) {
  const dir = delta > 0 ? 'up' : delta < 0 ? 'down' : 'flat';
  const good = goodWhen !== 'none' && dir === goodWhen;
  const bad = goodWhen !== 'none' && dir !== 'flat' && dir !== goodWhen;
  const arrow = dir === 'up' ? '▲' : dir === 'down' ? '▼' : '■';
  return (
    <span className={cn('tabular inline-flex items-center gap-1 font-mono text-2xs', good ? 'text-emerald-fg' : bad ? 'text-crimson-fg' : 'text-fg-subtle')}>
      <span aria-hidden>{arrow}</span>
      <span>
        {delta > 0 ? '+' : ''}
        {delta}
        {suffix}
      </span>
      <span className="sr-only">{dir === 'flat' ? 'no change' : dir === 'up' ? 'increase' : 'decrease'}</span>
    </span>
  );
}
