import { useMemo } from 'react';
import { Bar, BarChart, Cell, LabelList, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { useTheme } from '../../app/providers/ThemeProvider';
import { readCssColor, SEVERITIES, severityMeta } from '../../lib/severity';

const SHAPE_PATH: Record<string, string> = {
  diamond: 'M6 0.8 11.2 6 6 11.2 0.8 6Z',
  triangle: 'M6 1 11.4 10.8H0.6Z',
  square: 'M1.5 1.5h9v9h-9Z',
  circle: 'M6 1.4a4.6 4.6 0 1 0 0.001 0Z',
  dot: 'M6 3.4a2.6 2.6 0 1 0 0.001 0Z',
};

interface TickProps {
  x?: number;
  y?: number;
  payload?: { value: string };
  colors: Record<string, string>;
  fg: string;
}

/** Y-axis tick: severity shape + monospace label, so the chart reads without colour. */
function SeverityTick({ x = 0, y = 0, payload, colors, fg }: TickProps) {
  const meta = severityMeta(payload?.value);
  return (
    <g transform={`translate(${x - 92},${y - 6})`}>
      <path d={SHAPE_PATH[meta.shape]} fill={colors[meta.key]} />
      <text x={18} y={10} fill={fg} fontSize={11} fontFamily="var(--font-mono)" letterSpacing="0.08em">
        {meta.short}
      </text>
    </g>
  );
}

export interface SeverityChartProps {
  distribution: { name: string; value: number }[];
  height?: number;
}

/** Thin horizontal bars in fixed severity order; monochrome track, accent-coloured fill. */
export function SeverityChart({ distribution, height = 190 }: SeverityChartProps) {
  const { theme } = useTheme();

  const { data, colors, fg, track, total } = useMemo(() => {
    const byName = new Map(distribution.map((d) => [severityMeta(d.name).key, d.value]));
    const rows = [...SEVERITIES].map((s) => ({ name: s.key, value: byName.get(s.key) ?? 0 }));
    const c: Record<string, string> = {};
    SEVERITIES.forEach((s) => (c[s.key] = readCssColor(s.cssVar)));
    return {
      data: rows,
      colors: c,
      fg: readCssColor('--fg-muted'),
      track: readCssColor('--line'),
      total: rows.reduce((a, r) => a + r.value, 0),
    };
    // theme is a dependency so colours are re-read from CSS when it changes
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [distribution, theme]);

  const max = Math.max(1, ...data.map((d) => d.value));

  return (
    <figure aria-label={`Open findings by severity, ${total} total`} className="w-full">
      <div style={{ height }} className="w-full">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={data} layout="vertical" margin={{ top: 4, right: 40, bottom: 4, left: 96 }} barCategoryGap={10}>
            <XAxis type="number" hide domain={[0, max]} />
            <YAxis type="category" dataKey="name" axisLine={false} tickLine={false} width={1} tick={<SeverityTick colors={colors} fg={fg} />} />
            <Tooltip
              cursor={{ fill: 'transparent' }}
              contentStyle={{
                background: readCssColor('--bg-surface-3'),
                border: `1px solid ${readCssColor('--line-strong')}`,
                borderRadius: 2,
                fontFamily: 'var(--font-mono)',
                fontSize: 11,
                color: readCssColor('--fg'),
              }}
              itemStyle={{ color: readCssColor('--fg') }}
              labelStyle={{ color: fg }}
              formatter={(v: number) => [v, 'open']}
            />
            <Bar dataKey="value" barSize={7} radius={0} background={{ fill: track }} isAnimationActive={false}>
              {data.map((d) => (
                <Cell key={d.name} fill={colors[d.name]} />
              ))}
              <LabelList dataKey="value" position="right" offset={8} fill={fg} fontSize={11} fontFamily="var(--font-mono)" />
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      </div>
      <figcaption className="sr-only">
        {data.map((d) => `${d.name}: ${d.value}`).join(', ')}
      </figcaption>
    </figure>
  );
}
