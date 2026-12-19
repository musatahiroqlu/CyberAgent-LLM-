import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  Cpu,
  Play,
  RefreshCw,
  Shield,
  ShieldAlert,
  Wrench,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../services/api';
import type { AIOverview, DashboardData } from '../types';
import { PageHeader, SEVERITY_COLORS, SeverityBadge, StatusBadge } from '../components/ui/Badges';

export function DashboardPage() {
  const [data, setData] = useState<DashboardData | null>(null);
  const [aiOverview, setAiOverview] = useState<AIOverview | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const [res, ai] = await Promise.all([api.getDashboard(), api.getAIOverview()]);
      setData(res);
      setAiOverview(ai);
    } catch (e: any) {
      setError(e.message || 'Failed to load dashboard');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const m = data?.metrics;

  return (
    <div>
      <PageHeader
        title="Security Operations Dashboard"
        subtitle="Real-time posture, scan metrics, findings, and local AI readiness backed by SQLite."
        actions={
          <>
            <button onClick={load} className="cyber-btn-secondary" disabled={loading}>
              <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />
              Refresh
            </button>
            <Link to="/scans/new" className="cyber-btn-primary">
              <Play className="h-4 w-4" />
              New Security Scan
            </Link>
          </>
        }
      />

      {error && (
        <div className="mb-5 rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-400">
          {error}
        </div>
      )}

      {/* Top KPI Row */}
      <div className="mb-6 grid grid-cols-2 gap-4 lg:grid-cols-6">
        <KpiCard label="Total Scans" value={m?.total_scans ?? 0} icon={<Activity className="h-4 w-4 text-violet-400" />} />
        <KpiCard label="Total Findings" value={m?.total_findings ?? 0} icon={<ShieldAlert className="h-4 w-4 text-slate-300" />} />
        <KpiCard label="Critical" value={m?.critical ?? 0} valueClass="text-red-400" />
        <KpiCard label="High" value={m?.high ?? 0} valueClass="text-orange-400" />
        <KpiCard label="Medium" value={m?.medium ?? 0} valueClass="text-yellow-400" />
        <KpiCard label="Low" value={m?.low ?? 0} valueClass="text-sky-400" />
      </div>

      {/* AI Analysis Overview */}
      {aiOverview && (
        <div className="cyber-card mb-6 grid grid-cols-2 gap-4 p-4 lg:grid-cols-5">
          <div>
            <div className="text-xs text-muted">AI Analyzed</div>
            <div className="mt-1 text-xl font-bold text-foreground">{aiOverview.total_analyzed}</div>
          </div>
          <div>
            <div className="text-xs text-muted">Needs Verification</div>
            <div className="mt-1 text-xl font-bold text-yellow-400">{aiOverview.needs_verification}</div>
          </div>
          <div>
            <div className="text-xs text-muted">Likely True Positives</div>
            <div className="mt-1 text-xl font-bold text-orange-400">{aiOverview.likely_true_positives}</div>
          </div>
          <div>
            <div className="text-xs text-muted">Likely False Positives</div>
            <div className="mt-1 text-xl font-bold text-emerald-400">{aiOverview.likely_false_positives}</div>
          </div>
          <div>
            <div className="text-xs text-muted">High-Priority AI Items</div>
            <div className="mt-1 text-xl font-bold text-red-400">{aiOverview.high_priority_count}</div>
          </div>
        </div>
      )}

      {/* Posture + Severity Chart + Ollama Status */}
      <div className="mb-6 grid grid-cols-1 gap-4 lg:grid-cols-12">
        <div className="cyber-card p-5 lg:col-span-3 flex flex-col justify-between">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-muted">Security Posture</span>
            <Shield className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="my-4">
            <div className="text-4xl font-bold tracking-tight text-foreground">
              {m?.posture_score !== null && m?.posture_score !== undefined ? `${m.posture_score}` : '—'}
              {m?.posture_score !== null && m?.posture_score !== undefined && (
                <span className="ml-1 text-base font-normal text-muted">/ 100</span>
              )}
            </div>
            <p className="mt-1 text-xs text-muted">
              {m?.posture_score === null
                ? 'Run a scan to compute live security posture.'
                : `${m?.open_findings ?? 0} open finding(s) across ${m?.total_projects ?? 0} project(s).`}
            </p>
          </div>
          <div className="h-2 w-full overflow-hidden rounded-full bg-elevated">
            <div
              className="h-full rounded-full bg-gradient-to-r from-violet-500 to-emerald-400 transition-all"
              style={{ width: `${m?.posture_score ?? 0}%` }}
            />
          </div>
        </div>

        <div className="cyber-card p-5 lg:col-span-6">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-foreground">Open Vulnerability Distribution</h2>
            <span className="text-xs text-muted">From SQLite records</span>
          </div>
          <div className="h-44 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data?.severity_distribution || []}>
                <XAxis dataKey="name" stroke="#8fa0b9" fontSize={12} tickLine={false} axisLine={false} />
                <YAxis stroke="#8fa0b9" fontSize={12} allowDecimals={false} tickLine={false} axisLine={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0f172a',
                    borderColor: '#1e2c48',
                    borderRadius: '8px',
                    fontSize: '12px',
                  }}
                />
                <Bar dataKey="value" radius={[6, 6, 0, 0]}>
                  {(data?.severity_distribution || []).map((entry) => (
                    <Cell key={entry.name} fill={SEVERITY_COLORS[entry.name] || '#64748b'} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="cyber-card p-5 lg:col-span-3 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold uppercase tracking-wider text-muted">Local AI Engine</span>
              <Cpu className="h-4 w-4 text-violet-400" />
            </div>
            <div className="mt-3 flex items-center gap-2">
              <span
                className={`h-2.5 w-2.5 rounded-full ${
                  data?.ollama.connected && data?.ollama.model_available
                    ? 'bg-emerald-400'
                    : data?.ollama.connected
                      ? 'bg-yellow-400'
                      : 'bg-red-400'
                }`}
              />
              <span className="text-sm font-semibold text-foreground">
                {data?.ollama.connected
                  ? data?.ollama.model_available
                    ? 'Ready (Ollama)'
                    : 'Model Missing'
                  : 'Disconnected'}
              </span>
            </div>
            <div className="mt-2 break-all rounded-md bg-elevated px-2.5 py-1.5 font-mono text-[11px] text-muted">
              {data?.ollama.configured_model || '—'}
            </div>
            {data?.ollama.error && (
              <p className="mt-2 flex items-start gap-1.5 text-xs text-yellow-400">
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                {data.ollama.error}
              </p>
            )}
          </div>
          <Link to="/analyst" className="cyber-btn-secondary mt-4 w-full text-xs">
            Open AI Security Analyst
          </Link>
        </div>
      </div>

      {/* Bottom Grid: Recent Scans, Latest Findings, Tool Inventory */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <div className="cyber-card p-5 lg:col-span-5">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-foreground">Recent Scan Activity</h2>
            <Link to="/history" className="text-xs text-violet-400 hover:underline">
              View all
            </Link>
          </div>
          {!data?.recent_scans.length ? (
            <p className="py-8 text-center text-sm text-muted">
              No scans executed yet. Start your first local security assessment.
            </p>
          ) : (
            <div className="space-y-2.5">
              {data.recent_scans.map((s) => (
                <Link
                  key={s.id}
                  to={`/scans/${s.id}`}
                  className="flex items-center justify-between rounded-lg border border-line bg-elevated/40 px-3 py-2.5 transition hover:border-violet-500/40"
                >
                  <div className="min-w-0 pr-3">
                    <div className="truncate text-sm font-medium text-foreground">
                      #{s.id} {s.project_name || 'Project'}
                    </div>
                    <div className="truncate text-xs text-muted">{s.target_display}</div>
                  </div>
                  <div className="flex shrink-0 items-center gap-2">
                    <span className="text-xs text-muted">{s.findings_count} findings</span>
                    <StatusBadge status={s.status} />
                  </div>
                </Link>
              ))}
            </div>
          )}
        </div>

        <div className="cyber-card p-5 lg:col-span-4">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-foreground">Latest Findings</h2>
            <Link to="/findings" className="text-xs text-violet-400 hover:underline">
              Manage
            </Link>
          </div>
          {!data?.latest_findings.length ? (
            <p className="py-8 text-center text-sm text-muted">No vulnerabilities recorded yet.</p>
          ) : (
            <div className="space-y-2.5">
              {data.latest_findings.slice(0, 6).map((f) => (
                <Link
                  key={f.id}
                  to={`/findings?id=${f.id}`}
                  className="block rounded-lg border border-line bg-elevated/40 px-3 py-2 transition hover:border-violet-500/40"
                >
                  <div className="flex items-center justify-between gap-2">
                    <SeverityBadge severity={f.severity} />
                    <span className="text-[11px] font-mono text-muted">{f.detection_tool}</span>
                  </div>
                  <div className="mt-1 truncate text-xs font-medium text-foreground">{f.title}</div>
                  <div className="truncate text-[11px] text-muted">{f.affected_location}</div>
                </Link>
              ))}
            </div>
          )}
        </div>

        <div className="cyber-card p-5 lg:col-span-3">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-foreground">Security Tools</h2>
            <Wrench className="h-4 w-4 text-muted" />
          </div>
          <div className="space-y-2">
            {(data?.tools || []).map((t) => (
              <div
                key={t.name}
                className="flex items-center justify-between rounded-lg bg-elevated/40 px-3 py-2 text-xs"
              >
                <div className="min-w-0 pr-2">
                  <div className="truncate font-medium text-foreground">{t.display_name}</div>
                  <div className="truncate text-[10px] text-muted">{t.version || t.category}</div>
                </div>
                <StatusBadge status={t.status} />
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}

function KpiCard({
  label,
  value,
  valueClass = 'text-foreground',
  icon,
}: {
  label: string;
  value: number;
  valueClass?: string;
  icon?: React.ReactNode;
}) {
  return (
    <div className="cyber-card p-4">
      <div className="flex items-center justify-between">
        <span className="text-xs font-medium text-muted">{label}</span>
        {icon}
      </div>
      <div className={`mt-2 text-2xl font-bold tracking-tight ${valueClass}`}>{value}</div>
    </div>
  );
}
