import React, { useEffect, useRef, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { FileText, ShieldAlert, Square, Terminal } from 'lucide-react';
import { api, createScanWebSocket } from '../services/api';
import type { Scan } from '../types';
import { PageHeader, SeverityBadge, StatusBadge } from '../components/ui/Badges';

export function LiveScanPage() {
  const { id } = useParams();
  const scanId = Number(id);
  const [scan, setScan] = useState<Scan | null>(null);
  const [logs, setLogs] = useState<string[]>([]);
  const [discovered, setDiscovered] = useState<any[]>([]);
  const [wsConnected, setWsConnected] = useState(false);
  const logEndRef = useRef<HTMLDivElement>(null);

  const loadScan = async () => {
    try {
      const data = await api.getScan(scanId);
      setScan(data);
      const taskLogs = data.tasks
        .filter((t) => t.log_output)
        .flatMap((t) => [`--- [${t.tool_name}] ---`, ...t.log_output.split('\n')]);
      if (taskLogs.length > 0 && logs.length === 0) {
        setLogs(taskLogs);
      }
    } catch {
      // handled in UI
    }
  };

  useEffect(() => {
    loadScan();
    const ws = createScanWebSocket(scanId);
    ws.onopen = () => setWsConnected(true);
    ws.onclose = () => setWsConnected(false);
    ws.onmessage = (evt) => {
      try {
        const msg = JSON.parse(evt.data);
        if (msg.type === 'log') {
          setLogs((prev) => [...prev.slice(-300), `[${msg.tool_name}] ${msg.line}`]);
        } else if (msg.type === 'finding_discovered' && msg.finding) {
          setDiscovered((prev) => [msg.finding, ...prev]);
        } else if (msg.type === 'task_update' || msg.type === 'scan_status') {
          loadScan();
        }
      } catch {
        // ignore malformed event
      }
    };
    const poll = window.setInterval(loadScan, 4000);
    return () => {
      ws.close();
      window.clearInterval(poll);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [scanId]);

  useEffect(() => {
    logEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [logs]);

  if (!scan) {
    return <div className="py-12 text-center text-sm text-muted">Loading scan #{scanId}...</div>;
  }

  return (
    <div>
      <PageHeader
        title={`Scan #${scan.id} — ${scan.project_name || 'Assessment'}`}
        subtitle={`Target: ${scan.target_display} • Intensity: ${scan.intensity}`}
        actions={
          <>
            <span className="inline-flex items-center gap-1.5 rounded-full border border-line bg-elevated px-3 py-1.5 text-xs text-muted">
              <span className={`h-2 w-2 rounded-full ${wsConnected ? 'bg-emerald-400' : 'bg-yellow-400'}`} />
              {wsConnected ? 'WebSocket Live' : 'Polling Fallback'}
            </span>
            {scan.status === 'running' && (
              <button onClick={() => api.cancelScan(scan.id)} className="cyber-btn-secondary text-red-400">
                <Square className="h-3.5 w-3.5" />
                Cancel Scan
              </button>
            )}
            <Link to={`/findings?scan_id=${scan.id}`} className="cyber-btn-secondary">
              <ShieldAlert className="h-4 w-4" />
              View Findings ({scan.findings_count})
            </Link>
            <Link to={`/reports?scan_id=${scan.id}`} className="cyber-btn-primary">
              <FileText className="h-4 w-4" />
              Generate Report
            </Link>
          </>
        }
      />

      {/* Status Overview Row */}
      <div className="mb-5 grid grid-cols-2 gap-4 lg:grid-cols-4">
        <div className="cyber-card p-4">
          <div className="text-xs text-muted">Status</div>
          <div className="mt-2">
            <StatusBadge status={scan.status} />
          </div>
        </div>
        <div className="cyber-card p-4">
          <div className="text-xs text-muted">Current Stage</div>
          <div className="mt-1.5 text-sm font-semibold capitalize text-foreground">
            {scan.current_stage.replace(/_/g, ' ')}
          </div>
        </div>
        <div className="cyber-card p-4">
          <div className="text-xs text-muted">Active Tool</div>
          <div className="mt-1.5 font-mono text-sm text-violet-300">{scan.active_tool || 'None'}</div>
        </div>
        <div className="cyber-card p-4">
          <div className="text-xs text-muted">Duration</div>
          <div className="mt-1.5 text-sm font-semibold text-foreground">
            {scan.duration_seconds !== null ? `${scan.duration_seconds}s` : scan.status === 'running' ? 'In progress...' : '—'}
          </div>
        </div>
      </div>

      {/* Tasks & Log Stream */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <div className="cyber-card p-5 lg:col-span-5">
          <h2 className="mb-3 text-sm font-semibold text-foreground">Tool Execution Tasks</h2>
          <div className="space-y-2.5">
            {scan.tasks.map((t) => (
              <div key={t.id} className="rounded-lg border border-line bg-elevated/40 p-3">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-sm font-medium text-foreground">{t.stage_name}</span>
                  <StatusBadge status={t.status} />
                </div>
                <div className="mt-1 flex items-center justify-between text-[11px] text-muted">
                  <span>{t.findings_found} finding(s)</span>
                  <span>{t.duration_seconds !== null ? `${t.duration_seconds}s` : ''}</span>
                </div>
                {t.error_message && (
                  <p className="mt-1.5 text-xs text-red-400">{t.error_message}</p>
                )}
              </div>
            ))}
          </div>

          {scan.summary_text && (
            <div className="mt-4 rounded-lg border border-violet-500/25 bg-violet-500/10 p-3">
              <div className="text-xs font-semibold text-violet-300">Executive Summary</div>
              <p className="mt-1 whitespace-pre-wrap text-xs text-foreground/90">{scan.summary_text}</p>
            </div>
          )}
        </div>

        <div className="flex flex-col gap-4 lg:col-span-7">
          <div className="cyber-card p-4">
            <div className="mb-2 flex items-center gap-2 text-sm font-semibold text-foreground">
              <Terminal className="h-4 w-4 text-emerald-400" />
              Live Execution Log Stream
            </div>
            <div className="h-72 overflow-y-auto rounded-lg bg-[#04070e] p-3 font-mono text-xs text-emerald-300/90">
              {logs.length === 0 ? (
                <div className="text-slate-500">Waiting for tool output...</div>
              ) : (
                logs.map((line, idx) => (
                  <div key={idx} className="whitespace-pre-wrap leading-relaxed">
                    {line}
                  </div>
                ))
              )}
              <div ref={logEndRef} />
            </div>
          </div>

          {discovered.length > 0 && (
            <div className="cyber-card p-4">
              <h3 className="mb-2 text-sm font-semibold text-foreground">Newly Discovered Findings</h3>
              <div className="space-y-2">
                {discovered.slice(0, 8).map((f) => (
                  <div key={f.id} className="flex items-center justify-between rounded bg-elevated/40 px-3 py-2 text-xs">
                    <div className="min-w-0 pr-2">
                      <span className="font-medium text-foreground">{f.title}</span>
                      <span className="ml-2 text-muted">{f.affected_location}</span>
                    </div>
                    <SeverityBadge severity={f.severity} />
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
