import { useEffect, useMemo, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { Download, Eye, FilePlus2 } from 'lucide-react';
import { api } from '../../services/api';
import type { ReportItem } from '../../types';
import { useAsync } from '../../lib/hooks/useAsync';
import { usePageSearch } from '../../lib/pageSearch';
import { errorMessage, parseDate, relativeTime, scanCode } from '../../lib/format';
import { isScanFinished } from '../../lib/scanPipeline';
import { cn } from '../../lib/cn';
import {
  Badge,
  Button,
  CodeBlock,
  Drawer,
  EmptyState,
  ErrorState,
  Field,
  FilterBar,
  FilterChips,
  IconButton,
  Modal,
  PageHeader,
  SearchInput,
  Select,
  Skeleton,
  Table,
  buttonClass,
  useToast,
  type Column,
} from '../../components/ui';

type Format = 'html' | 'json' | 'markdown';
type FileFormat = 'html' | 'json' | 'md';

const FORMATS: { id: Format; label: string; desc: string }[] = [
  { id: 'html', label: 'HTML', desc: 'Readable, self-contained page for people.' },
  { id: 'json', label: 'JSON', desc: 'Machine-readable, for pipelines and tickets.' },
  { id: 'markdown', label: 'Markdown', desc: 'For wikis, PRs and chat.' },
];

const scanIdOf = (filename: string): number | null => {
  const m = /cyberagent_scan_(\d+)_/.exec(filename);
  return m ? Number(m[1]) : null;
};

const sizeLabel = (b: number) => (b < 1024 ? `${b} B` : b < 1024 * 1024 ? `${(b / 1024).toFixed(1)} KB` : `${(b / 1024 / 1024).toFixed(1)} MB`);
const downloadUrl = (f: string) => `/api/reports/download/${encodeURIComponent(f)}`;

function Preview({ report, onClose }: { report: ReportItem | null; onClose: () => void }) {
  const [text, setText] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!report) return;
    let alive = true;
    setText(null);
    setError(null);
    api
      .getReportText(report.filename)
      .then((t) => alive && setText(t))
      .catch((e) => alive && setError(errorMessage(e)));
    return () => {
      alive = false;
    };
  }, [report]);

  if (!report) return null;
  const fmt = report.format as FileFormat;
  let body = text;
  if (text && fmt === 'json') {
    try {
      body = JSON.stringify(JSON.parse(text), null, 2);
    } catch {
      body = text;
    }
  }

  return (
    <Drawer
      open
      onClose={onClose}
      width="xl"
      eyebrow={`${report.format} · ${sizeLabel(report.size_bytes)}`}
      title={<span className="break-all">{report.filename}</span>}
      footer={
        <a href={downloadUrl(report.filename)} download className={buttonClass('primary', 'sm')}>
          <Download aria-hidden />
          Download
        </a>
      }
    >
      {error ? (
        <ErrorState message={error} />
      ) : text === null ? (
        <Skeleton label="loading report" />
      ) : fmt === 'html' ? (
        // sandbox without allow-scripts: the report renders but cannot run code
        <iframe title={`Preview of ${report.filename}`} sandbox="" srcDoc={text} className="h-[calc(100vh-190px)] w-full rounded-md border border-line bg-white" />
      ) : (
        <CodeBlock code={body ?? ''} filename={report.filename} language={fmt} maxHeight="calc(100vh - 220px)" />
      )}
    </Drawer>
  );
}

export function ReportsPage() {
  const { toast } = useToast();
  const [params, setParams] = useSearchParams();
  const data = useAsync(() => Promise.all([api.getReports(), api.getScans()]), []);
  const reports = data.data?.[0] ?? [];
  // Newest first; the modal defaults to the newest finished scan.
  const scans = useMemo(() => [...(data.data?.[1] ?? [])].sort((a, b) => (parseDate(b.created_at)?.getTime() ?? 0) - (parseDate(a.created_at)?.getTime() ?? 0)), [data.data]);

  const wantedScan = params.get('scan_id') ? Number(params.get('scan_id')) : null;
  const [modalOpen, setModalOpen] = useState(wantedScan !== null);
  const [scanId, setScanId] = useState<number | null>(wantedScan);
  const [format, setFormat] = useState<Format>('html');
  const [busy, setBusy] = useState(false);
  const [preview, setPreview] = useState<ReportItem | null>(null);
  const [q, setQ] = useState('');
  const [formats, setFormats] = useState<FileFormat[]>([]);
  const searchRef = useRef<HTMLInputElement>(null);
  usePageSearch(searchRef);

  useEffect(() => {
    if (scanId === null && scans.length > 0) setScanId((scans.find(isScanFinished) ?? scans[0]).id);
  }, [scans, scanId]);

  const rows = useMemo(
    () =>
      reports.filter(
        (r) => (formats.length === 0 || formats.includes(r.format as FileFormat)) && (!q.trim() || r.filename.toLowerCase().includes(q.trim().toLowerCase()) || String(scanIdOf(r.filename)) === q.trim().replace('#', ''))
      ),
    [reports, formats, q]
  );

  const generate = async () => {
    if (scanId === null) return;
    setBusy(true);
    try {
      const res = await api.generateReport(scanId, format);
      setModalOpen(false);
      if (params.get('scan_id')) setParams({}, { replace: true });
      toast({ tone: 'success', title: 'Report generated', message: res.filename });
      const list = await api.getReports();
      data.setData((prev) => [list, prev?.[1] ?? scans]);
      const created = list.find((r) => r.filename === res.filename);
      if (created) setPreview(created);
    } catch (e) {
      toast({ tone: 'error', title: 'Report failed', message: errorMessage(e) });
    } finally {
      setBusy(false);
    }
  };

  const columns: Column<ReportItem>[] = [
    { key: 'name', header: 'File', mono: true, cell: (r) => <span className="block max-w-[360px] truncate text-fg">{r.filename}</span>, sortValue: (r) => r.filename },
    {
      key: 'scan',
      header: 'Scan',
      width: 'w-28',
      mono: true,
      cell: (r) => {
        const id = scanIdOf(r.filename);
        return id ? (
          <Link to={`/scans/${id}`} onClick={(e) => e.stopPropagation()} className="text-fg-muted hover:text-crimson-fg">
            {scanCode(id)}
          </Link>
        ) : (
          '—'
        );
      },
      sortValue: (r) => scanIdOf(r.filename) ?? 0,
    },
    { key: 'format', header: 'Format', width: 'w-24', cell: (r) => <Badge tone="outline">{r.format}</Badge>, sortValue: (r) => r.format },
    { key: 'size', header: 'Size', width: 'w-24', align: 'right', mono: true, cell: (r) => <span className="text-fg-muted">{sizeLabel(r.size_bytes)}</span>, sortValue: (r) => r.size_bytes },
    { key: 'time', header: 'Generated', width: 'w-28', align: 'right', mono: true, cell: (r) => <span className="text-fg-subtle">{relativeTime(new Date(r.modified_at * 1000).toISOString())}</span>, sortValue: (r) => r.modified_at },
    {
      key: 'actions',
      header: <span className="sr-only">Actions</span>,
      width: 'w-24',
      align: 'right',
      cell: (r) => (
        <span className="inline-flex items-center gap-1" onClick={(e) => e.stopPropagation()}>
          <IconButton label={`Preview ${r.filename}`} icon={<Eye />} size="sm" onClick={() => setPreview(r)} />
          <a href={downloadUrl(r.filename)} download aria-label={`Download ${r.filename}`} title="Download" className={buttonClass('ghost', 'sm', 'w-7 px-0')}>
            <Download aria-hidden />
          </a>
        </span>
      ),
    },
  ];

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        eyebrow="analysis // reports"
        title="Reports"
        description="Generated assessment reports with redacted evidence. Files live in agent_workspace/reports/."
        actions={
          <Button variant="primary" leadingIcon={<FilePlus2 />} disabled={scans.length === 0} onClick={() => setModalOpen(true)}>
            New report
          </Button>
        }
      />

      {data.loading ? (
        <Skeleton label="loading reports" lines={4} />
      ) : !data.data ? (
        <ErrorState message={`${data.error ?? 'No data'}. Is the backend running?`} onRetry={() => void data.reload()} />
      ) : reports.length === 0 ? (
        <EmptyState
          code="0 REPORTS"
          title="No reports yet"
          description={scans.length ? 'Generate one from any finished scan.' : 'Run a scan first; reports are built from scan results.'}
          action={
            scans.length > 0 && (
              <Button variant="primary" leadingIcon={<FilePlus2 />} onClick={() => setModalOpen(true)}>
                New report
              </Button>
            )
          }
        />
      ) : (
        <>
          <FilterBar activeCount={formats.length + (q ? 1 : 0)} onClear={() => {
              setFormats([]);
              setQ('');
            }} trailing={<span className="font-mono text-2xs tabular text-fg-subtle">{rows.length}/{reports.length}</span>}>
            <SearchInput ref={searchRef} value={q} onChange={setQ} shortcut="/" label="Search reports" placeholder="file name or scan #" className="w-full sm:w-64" />
            <FilterChips<FileFormat> label="Format" selected={formats} onChange={setFormats} options={[{ value: 'html', label: 'html' }, { value: 'json', label: 'json' }, { value: 'md', label: 'md' }]} />
          </FilterBar>
          <Table
            label="Reports"
            columns={columns}
            rows={rows}
            rowKey={(r) => r.filename}
            onRowClick={setPreview}
            activeKey={preview?.filename ?? null}
            initialSort={{ key: 'time', dir: 'desc' }}
            empty={<EmptyState code="0 MATCHES" title="No reports match" className="border-0" />}
          />
        </>
      )}

      <Modal
        open={modalOpen}
        onClose={() => setModalOpen(false)}
        eyebrow="reports // new"
        title="Generate report"
        footer={
          <>
            <Button variant="ghost" onClick={() => setModalOpen(false)}>
              Cancel
            </Button>
            <Button variant="primary" loading={busy} disabled={scanId === null} onClick={generate}>
              Generate
            </Button>
          </>
        }
      >
        <div className="flex flex-col gap-4">
          <Field label="Scan">
            {({ id }) => (
              <Select id={id} value={scanId ?? ''} onChange={(e) => setScanId(e.target.value ? Number(e.target.value) : null)}>
                {scans.map((s) => (
                  <option key={s.id} value={s.id}>
                    {scanCode(s.id)} · {s.project_name ?? ''} · {s.findings_count} findings · {s.status}
                  </option>
                ))}
              </Select>
            )}
          </Field>
          <fieldset>
            <legend className="label-mono mb-2">Format</legend>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
              {FORMATS.map((f) => (
                <label
                  key={f.id}
                  className={cn(
                    'flex cursor-pointer flex-col gap-1 rounded-md border p-3 transition-colors duration-fast has-[:focus-visible]:outline has-[:focus-visible]:outline-2 has-[:focus-visible]:outline-crimson-fg',
                    format === f.id ? 'border-crimson-bright/70 bg-crimson-bright/[0.06]' : 'border-line hover:border-line-strong'
                  )}
                >
                  <input type="radio" name="format" className="sr-only" checked={format === f.id} onChange={() => setFormat(f.id)} />
                  <span className="font-mono text-sm text-fg">{f.label}</span>
                  <span className="text-xs text-fg-subtle">{f.desc}</span>
                </label>
              ))}
            </div>
          </fieldset>
        </div>
      </Modal>

      <Preview report={preview} onClose={() => setPreview(null)} />
    </div>
  );
}
