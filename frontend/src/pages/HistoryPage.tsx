import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { GitCompare } from 'lucide-react';
import { api } from '../services/api';
import type { Scan } from '../types';
import { PageHeader, SeverityBadge, StatusBadge } from '../components/ui/Badges';

export function HistoryPage() {
  const [scans, setScans] = useState<Scan[]>([]);
  const [baseId, setBaseId] = useState<number | ''>('');
  const [targetId, setTargetId] = useState<number | ''>('');
  const [comparison, setComparison] = useState<any | null>(null);

  useEffect(() => {
    api.getScans().then((s) => {
      setScans(s);
      if (s.length >= 2) {
        setBaseId(s[1].id);
        setTargetId(s[0].id);
      }
    });
  }, []);

  const handleCompare = async () => {
    if (!baseId || !targetId) return;
    const res = await api.compareScans(Number(baseId), Number(targetId));
    setComparison(res);
  };

  return (
    <div>
      <PageHeader
        title="Scan History & Comparison"
        subtitle="Review past assessments and compare two scans to track new vs. resolved vulnerabilities."
      />

      {scans.length >= 2 && (
        <div className="cyber-card mb-6 p-5">
          <div className="mb-3 flex items-center gap-2 text-sm font-semibold text-foreground">
            <GitCompare className="h-4 w-4 text-violet-400" />
            Compare Two Scans
          </div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3 sm:items-end">
            <div>
              <label className="mb-1 block text-xs text-muted">Baseline Scan</label>
              <select className="cyber-input" value={baseId} onChange={(e) => setBaseId(Number(e.target.value))}>
                {scans.map((s) => (
                  <option key={s.id} value={s.id}>#{s.id} — {s.project_name} ({s.findings_count})</option>
                ))}
              </select>
            </div>
            <div>
              <label className="mb-1 block text-xs text-muted">Target Scan</label>
              <select className="cyber-input" value={targetId} onChange={(e) => setTargetId(Number(e.target.value))}>
                {scans.map((s) => (
                  <option key={s.id} value={s.id}>#{s.id} — {s.project_name} ({s.findings_count})</option>
                ))}
              </select>
            </div>
            <button onClick={handleCompare} className="cyber-btn-primary">
              Compare Scans
            </button>
          </div>

          {comparison && (
            <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-3">
              <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-3">
                <div className="text-xs font-semibold text-red-400">New ({comparison.new_count})</div>
                <div className="mt-2 space-y-1 text-xs">
                  {comparison.new_findings.map((f: any) => (
                    <div key={f.id} className="flex items-center justify-between gap-2">
                      <span className="truncate">{f.title}</span>
                      <SeverityBadge severity={f.severity} />
                    </div>
                  ))}
                </div>
              </div>
              <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3">
                <div className="text-xs font-semibold text-emerald-400">Resolved ({comparison.resolved_count})</div>
                <div className="mt-2 space-y-1 text-xs">
                  {comparison.resolved_findings.map((f: any) => (
                    <div key={f.id} className="truncate text-foreground/90">{f.title}</div>
                  ))}
                </div>
              </div>
              <div className="rounded-lg border border-line bg-elevated/40 p-3">
                <div className="text-xs font-semibold text-muted">Persisting ({comparison.persisting_count})</div>
                <div className="mt-2 space-y-1 text-xs">
                  {comparison.persisting_findings.map((f: any) => (
                    <div key={f.id} className="truncate text-muted">{f.title}</div>
                  ))}
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      <div className="cyber-card overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-line bg-elevated/40 text-xs uppercase text-muted">
            <tr>
              <th className="px-4 py-3">Scan</th>
              <th className="px-4 py-3">Project</th>
              <th className="px-4 py-3">Target</th>
              <th className="px-4 py-3">Categories</th>
              <th className="px-4 py-3">Findings</th>
              <th className="px-4 py-3">Duration</th>
              <th className="px-4 py-3">Status</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-line">
            {scans.length === 0 ? (
              <tr>
                <td colSpan={7} className="px-4 py-10 text-center text-muted">No scans recorded yet.</td>
              </tr>
            ) : (
              scans.map((s) => (
                <tr key={s.id} className="hover:bg-elevated/30">
                  <td className="px-4 py-3 font-mono text-xs">
                    <Link to={`/scans/${s.id}`} className="text-violet-400 hover:underline">
                      #{s.id}
                    </Link>
                  </td>
                  <td className="px-4 py-3 font-medium text-foreground">{s.project_name}</td>
                  <td className="max-w-xs truncate px-4 py-3 font-mono text-xs text-muted">{s.target_display}</td>
                  <td className="px-4 py-3 text-xs text-muted">{s.categories.join(', ')}</td>
                  <td className="px-4 py-3 font-semibold text-foreground">{s.findings_count}</td>
                  <td className="px-4 py-3 text-xs text-muted">{s.duration_seconds !== null ? `${s.duration_seconds}s` : '—'}</td>
                  <td className="px-4 py-3"><StatusBadge status={s.status} /></td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
