import React, { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Download, FileText } from 'lucide-react';
import { api } from '../services/api';
import type { ReportItem, Scan } from '../types';
import { PageHeader } from '../components/ui/Badges';

export function ReportsPage() {
  const [searchParams] = useSearchParams();
  const [scans, setScans] = useState<Scan[]>([]);
  const [reports, setReports] = useState<ReportItem[]>([]);
  const [scanId, setScanId] = useState<number | ''>(
    searchParams.get('scan_id') ? Number(searchParams.get('scan_id')) : ''
  );
  const [format, setFormat] = useState<'html' | 'json' | 'markdown'>('html');
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);

  const load = async () => {
    const [s, r] = await Promise.all([api.getScans(), api.getReports()]);
    setScans(s);
    setReports(r);
    if (!scanId && s.length > 0) setScanId(s[0].id);
  };

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleGenerate = async () => {
    if (!scanId) return;
    setBusy(true);
    setMsg(null);
    try {
      const res = await api.generateReport(Number(scanId), format);
      setMsg(`Report generated: ${res.filename}`);
      await load();
    } catch (e: any) {
      setMsg(`Error: ${e.message}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div>
      <PageHeader
        title="Security Reports"
        subtitle="Export downloadable HTML, JSON, and Markdown assessment reports with redacted evidence."
      />

      <div className="cyber-card mb-6 p-5">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-3 sm:items-end">
          <div>
            <label className="mb-1 block text-xs text-muted">Assessment Scan</label>
            <select className="cyber-input" value={scanId} onChange={(e) => setScanId(e.target.value ? Number(e.target.value) : '')}>
              {scans.length === 0 && <option value="">No scans available</option>}
              {scans.map((s) => (
                <option key={s.id} value={s.id}>
                  #{s.id} — {s.project_name} ({s.findings_count} findings)
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="mb-1 block text-xs text-muted">Report Format</label>
            <select className="cyber-input" value={format} onChange={(e) => setFormat(e.target.value as any)}>
              <option value="html">HTML Report (.html)</option>
              <option value="markdown">Markdown Report (.md)</option>
              <option value="json">Structured JSON (.json)</option>
            </select>
          </div>
          <button onClick={handleGenerate} disabled={busy || !scanId} className="cyber-btn-primary">
            <FileText className="h-4 w-4" />
            {busy ? 'Generating...' : 'Generate Report'}
          </button>
        </div>
        {msg && <p className="mt-3 text-xs text-emerald-400">{msg}</p>}
      </div>

      <div className="cyber-card overflow-hidden">
        <div className="border-b border-line px-5 py-3 text-sm font-semibold text-foreground">
          Generated Reports Archive
        </div>
        {reports.length === 0 ? (
          <div className="p-10 text-center text-sm text-muted">No reports generated yet.</div>
        ) : (
          <div className="divide-y divide-line">
            {reports.map((r) => (
              <div key={r.filename} className="flex items-center justify-between px-5 py-3.5 text-sm">
                <div>
                  <div className="font-mono text-xs font-medium text-foreground">{r.filename}</div>
                  <div className="text-[11px] text-muted">
                    {r.format.toUpperCase()} • {(r.size_bytes / 1024).toFixed(1)} KB
                  </div>
                </div>
                <a
                  href={`/api/reports/download/${encodeURIComponent(r.filename)}`}
                  download
                  className="cyber-btn-secondary text-xs"
                >
                  <Download className="h-3.5 w-3.5" />
                  Download
                </a>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
