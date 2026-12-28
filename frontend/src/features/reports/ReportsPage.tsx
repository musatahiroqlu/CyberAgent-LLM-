import { useEffect, useMemo, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { Download, Eye, FilePlus2 } from 'lucide-react';
import { api } from '../../services/api';
import type { ReportItem } from '../../types';
import { EXTERNAL_RUN_DONE, loadExternalRuns, type ExternalRunWithTarget } from '../../lib/externalRuns';
import { useAsync } from '../../lib/hooks/useAsync';
import { usePageSearch } from '../../lib/pageSearch';
import { errorMessage, externalRunCode, parseDate, relativeTime, scanCode } from '../../lib/format';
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

/** Which scan a report was built from: a local scan or an external scan run. */
function sourceOf(r: ReportItem): { kind: 'local' | 'external'; id: number } | null {
  if (r.source_id) return { kind: r.kind ?? 'local', id: r.source_id };
  const m = /cyberagent_(scan|external)_(\d+)_/.exec(r.filename);
  return m ? { kind: m[1] === 'external' ? 'external' : 'local', id: Number(m[2]) } : null;
}

const sourceCode = (src: { kind: 'local' | 'external'; id: number }) => (src.kind === 'external' ? externalRunCode(src.id) : scanCode(src.id));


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
  const data = useAsync(() => Promise.all([api.getReports(), api.getScans(), loadExternalRuns().catch(() => [] as ExternalRunWithTarget[])]), []);
  const reports = data.data?.[0] ?? [];
  const runs = data.data?.[2] ?? [];
  // Newest first; the modal defaults to the newest finished scan.
  const scans = useMemo(() => [...(data.data?.[1] ?? [])].sort((a, b) => (parseDate(b.created_at)?.getTime() ?? 0) - (parseDate(a.created_at)?.getTime() ?? 0)), [data.data]);

  // Modal source: 's:<scan id>' (local scan) or 'x:<run id>' (external scan run).
  const wantedSource = params.get('scan_id') ? `s:${params.get('scan_id')}` : params.get('external_scan_id') ? `x:${params.get('external_scan_id')}` : null;
  const [modalOpen, setModalOpen] = useState(wantedSource !== null);
  const [source, setSource] = useState<string | null>(wantedSource);
  const [format, setFormat] = useState<Format>('html');
  const [busy, setBusy] = useState(false);
  const [preview, setPreview] = useState<ReportItem | null>(null);
  const [q, setQ] = useState('');
  const [formats, setFormats] = useState<FileFormat[]>([]);
  const searchRef = useRef<HTMLInputElement>(null);
  usePageSearch(searchRef);

  useEffect(() => {
    if (source !== null) return;
    if (scans.length > 0) setSource(`s:${(scans.find(isScanFinished) ?? scans[0]).id}`);
    else if (runs.length > 0) setSource(`x:${(runs.find((r) => EXTERNAL_RUN_DONE.has(r.status)) ?? runs[0]).id}`);
  }, [scans, runs, source]);

  const rows = useMemo(
    () =>
      reports.filter(
        (r) => {
          const src = sourceOf(r);
          const needle = q.trim().toLowerCase();
          return (
            (formats.length === 0 || formats.includes(r.format as FileFormat)) &&
            (!needle || r.filename.toLowerCase().includes(needle) || String(src?.id) === needle.replace('#', '') || (src !== null && sourceCode(src).toLowerCase().includes(needle)))
          );
        }
      ),
    [reports, formats, q]
  );

  const generate = async () => {
    if (source === null) return;
    const id = Number(source.slice(2));
    setBusy(true);
    try {
      const res = await api.generateReport(source.startsWith('x:') ? { external_scan_id: id } : { scan_id: id }, format);
      setModalOpen(false);
      if (params.get('scan_id') || params.get('external_scan_id')) setParams({}, { replace: true });
      toast({ tone: 'success', title: 'Report generated', message: res.filename });
      const list = await api.getReports();
      data.setData((prev) => [list, prev?.[1] ?? scans, prev?.[2] ?? runs]);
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
        const src = sourceOf(r);
        if (!src) return '—';
        return (
          <Link
            to={src.kind === 'external' ? '/external-scans' : `/scans/${src.id}`}
            onClick={(e) => e.stopPropagation()}
            className="text-fg-muted hover:text-crimson-fg"
          >
            {sourceCode(src)}
          </Link>
        );
      },
      sortValue: (r) => {
        const src = sourceOf(r);
        return src ? `${src.kind}-${String(src.id).padStart(8, '0')}` : '';
      },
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
          <Button variant="primary" leadingIcon={<FilePlus2 />} disabled={scans.length === 0 && runs.length === 0} onClick={() => setModalOpen(true)}>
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
          description={scans.length || runs.length ? 'Generate one from any finished local scan or external scan run.' : 'Run a scan first; reports are built from scan results.'}
          action={
            (scans.length > 0 || runs.length > 0) && (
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
            <SearchInput ref={searchRef} value={q} onChange={setQ} shortcut="/" label="Search reports" placeholder="file name, SCN- or EXT-" className="w-full sm:w-64" />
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
            <Button variant="primary" loading={busy} disabled={source === null} onClick={generate}>
              Generate
            </Button>
          </>
        }
      >
        <div className="flex flex-col gap-4">
          <Field label="Scan">
            {({ id }) => (
              <Select id={id} value={source ?? ''} onChange={(e) => setSource(e.target.value || null)}>
                {scans.length > 0 && (
                  <optgroup label="Local project scans">
                    {scans.map((s) => (
                      <option key={`s${s.id}`} value={`s:${s.id}`}>
                        {scanCode(s.id)} · {s.project_name ?? ''} · {s.findings_count} findings · {s.status}
                      </option>
                    ))}
                  </optgroup>
                )}
                {runs.length > 0 && (
                  <optgroup label="External scan runs">
                    {runs.map((r) => (
                      <option key={`x${r.id}`} value={`x:${r.id}`}>
                        {externalRunCode(r.id)} · {r.target_name} · {r.profile} · {r.findings_count} findings · {r.status}
                      </option>
                    ))}
                  </optgroup>
                )}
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
