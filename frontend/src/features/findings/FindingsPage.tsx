import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Play, RefreshCw, Wrench, X } from 'lucide-react';
import { api } from '../../services/api';
import type { Finding, FindingSource, Severity } from '../../types';
import { useAsync } from '../../lib/hooks/useAsync';
import { usePageSearch } from '../../lib/pageSearch';
import { triageLabel } from '../../lib/aiAnalysis';
import { errorMessage, formatLocation, parseDate, plural, scanCode } from '../../lib/format';
import { codeOf, findingKey, fromExternal, isExternal } from '../../lib/findingSource';
import { SEVERITIES, severityMeta } from '../../lib/severity';
import { cn } from '../../lib/cn';
import {
  Badge,
  Button,
  ButtonLink,
  EmptyState,
  ErrorState,
  FilterBar,
  FilterChips,
  IconButton,
  PageHeader,
  SearchInput,
  Select,
  SeverityBadge,
  SeverityDot,
  Skeleton,
  StatusBadge,
  Table,
  ToolBadge,
  useToast,
  type Column,
  type RowKey,
} from '../../components/ui';
import { FINDING_STATUSES, FindingDrawer } from '../../components/domain/FindingDrawer';

type Since = 'all' | '24h' | '7d' | '30d';
const SINCE_MS: Record<Exclude<Since, 'all'>, number> = { '24h': 864e5, '7d': 7 * 864e5, '30d': 30 * 864e5 };

const SEVERITY_KEYS = SEVERITIES.map((s) => s.key);
const isSeverity = (v: string): v is Severity => (SEVERITY_KEYS as string[]).includes(v);

function useDebounced<T>(value: T, ms: number): T {
  const [v, setV] = useState(value);
  useEffect(() => {
    const t = window.setTimeout(() => setV(value), ms);
    return () => window.clearTimeout(t);
  }, [value, ms]);
  return v;
}

const COLUMNS: Column<Finding>[] = [
  {
    key: 'severity',
    header: 'Sev',
    width: 'w-24',
    cell: (f) => <SeverityBadge severity={f.severity} compact />,
    sortValue: (f) => severityMeta(f.severity).rank,
  },
  {
    key: 'title',
    header: 'Finding',
    cell: (f) => (
      <div className="min-w-0 max-w-[420px]">
        <div className="flex items-center gap-2">
          <span className="truncate text-fg">{f.title}</span>
          {f.occurrence_count > 1 && <span className="shrink-0 font-mono text-2xs text-fg-subtle">×{f.occurrence_count}</span>}
        </div>
        <div className="truncate font-mono text-2xs text-fg-subtle">
          {codeOf(f)}
          {isExternal(f) && <span className="text-fg-muted"> · external · {f.target_name ?? f.target_value}</span>}
        </div>
      </div>
    ),
    sortValue: (f) => f.title,
  },
  {
    key: 'location',
    header: 'Location',
    mono: true,
    cell: (f) => (
      <span className="block max-w-[280px] truncate text-fg-muted" title={formatLocation(f.affected_location, f.line_number)}>
        {formatLocation(f.affected_location, f.line_number)}
      </span>
    ),
    sortValue: (f) => f.affected_location,
  },
  { key: 'tool', header: 'Tool', width: 'w-36', cell: (f) => <ToolBadge tool={f.detection_tool} />, sortValue: (f) => f.detection_tool },
  { key: 'status', header: 'Status', width: 'w-36', cell: (f) => <StatusBadge status={f.status} />, sortValue: (f) => f.status },
  {
    key: 'ai',
    header: 'AI triage',
    width: 'w-32',
    cell: (f) => {
      const t = triageLabel(f.ai_analysis);
      return (
        <span className={cn('font-mono text-2xs uppercase tracking-wider', t.tone === 'risk' ? 'text-crimson-fg' : t.tone === 'safe' ? 'text-emerald-fg' : 'text-fg-subtle')}>
          {t.label}
        </span>
      );
    },
    sortValue: (f) => triageLabel(f.ai_analysis).label,
  },
  {
    key: 'priority',
    header: 'Prio',
    width: 'w-20',
    align: 'right',
    mono: true,
    cell: (f) => (f.priority_score !== null ? <span className="text-fg">{Math.round(f.priority_score)}</span> : <span className="text-fg-subtle">—</span>),
    sortValue: (f) => f.priority_score ?? -1,
  },
];

export function FindingsPage() {
  const { toast } = useToast();
  const [params, setParams] = useSearchParams();
  const scanFilter = params.get('scan_id') ?? '';
  const openId = params.get('id');
  const openXid = params.get('xid');

  const qParam = params.get('q') ?? '';
  const [search, setSearch] = useState(qParam);
  const debounced = useDebounced(search.trim(), 300);
  const [severities, setSeverities] = useState<Severity[]>(() => (params.get('severity') ?? '').split(',').filter(isSeverity));
  const [status, setStatus] = useState(() => params.get('status') ?? '');
  const [tool, setTool] = useState('');
  const [source, setSource] = useState<'' | FindingSource>(() => {
    const v = params.get('source');
    return v === 'local' || v === 'external' ? v : '';
  });
  const [externalError, setExternalError] = useState<string | null>(null);
  const [since, setSince] = useState<Since>('all');
  const [selected, setSelected] = useState<Set<RowKey>>(new Set());
  const [bulkBusy, setBulkBusy] = useState(false);
  const searchRef = useRef<HTMLInputElement>(null);

  usePageSearch(searchRef);

  // The palette's "search all findings" links here with ?q=; keep the box in sync when it changes.
  useEffect(() => {
    if (qParam) setSearch(qParam);
  }, [qParam]);

  // Local findings plus, unless the page is narrowed to one local scan, every target's
  // latest external-scan findings. An external failure must not hide local results.
  const findings = useAsync(async () => {
    const [local, external] = await Promise.all([
      api.getFindings({ scan_id: scanFilter || undefined, search: debounced || undefined }),
      scanFilter
        ? Promise.resolve([])
        : api.getExternalFindings({ search: debounced || undefined }).then(
            (rows) => {
              setExternalError(null);
              return rows.map(fromExternal);
            },
            (e: unknown) => {
              setExternalError(errorMessage(e));
              return [] as Finding[];
            }
          ),
    ]);
    return [...local, ...external];
  }, [scanFilter, debounced]);
  const all = findings.data ?? [];

  const tools = useMemo(() => [...new Set(all.map((f) => f.detection_tool))].sort(), [all]);

  const rows = useMemo(() => {
    const cutoff = since === 'all' ? null : Date.now() - SINCE_MS[since];
    return all.filter(
      (f) =>
        (severities.length === 0 || severities.includes(f.severity)) &&
        (!status || f.status === status) &&
        (!tool || f.detection_tool === tool) &&
        (!source || (source === 'external') === isExternal(f)) &&
        (cutoff === null || (parseDate(f.created_at)?.getTime() ?? 0) >= cutoff)
    );
  }, [all, severities, status, tool, source, since]);

  // Drop selections that are no longer visible.
  useEffect(() => {
    setSelected((prev) => {
      const visible = new Set<RowKey>(rows.map(findingKey));
      const next = new Set([...prev].filter((k) => visible.has(k)));
      return next.size === prev.size ? prev : next;
    });
  }, [rows]);

  const activeFilters = severities.length + (status ? 1 : 0) + (tool ? 1 : 0) + (source ? 1 : 0) + (since !== 'all' ? 1 : 0) + (search ? 1 : 0);
  const clearFilters = () => {
    setSeverities([]);
    setStatus('');
    setTool('');
    setSource('');
    setSince('all');
    setSearch('');
  };

  const setParam = useCallback(
    (key: string, value: string | null) => {
      setParams(
        (prev) => {
          const next = new URLSearchParams(prev);
          if (value === null) next.delete(key);
          else next.set(key, value);
          return next;
        },
        { replace: true }
      );
    },
    [setParams]
  );

  const current =
    (openXid ? all.find((f) => isExternal(f) && String(f.id) === openXid) : openId ? all.find((f) => !isExternal(f) && String(f.id) === openId) : undefined) ?? null;

  const openFinding = (f: Finding) =>
    setParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        next.delete(isExternal(f) ? 'id' : 'xid');
        next.set(isExternal(f) ? 'xid' : 'id', String(f.id));
        return next;
      },
      { replace: true }
    );
  const closeFinding = () =>
    setParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        next.delete('id');
        next.delete('xid');
        return next;
      },
      { replace: true }
    );

  const replaceFinding = (f: Finding) => findings.setData((prev) => (prev ?? []).map((x) => (findingKey(x) === findingKey(f) ? f : x)));

  const bulkSetStatus = async (next: string) => {
    const targets = all.filter((f) => selected.has(findingKey(f)));
    if (targets.length === 0) return;
    setBulkBusy(true);
    const results = await Promise.allSettled(
      targets.map((f) =>
        isExternal(f) ? api.updateExternalFinding(f.id, { status: next }).then(fromExternal) : api.updateFinding(f.id, { status: next })
      )
    );
    const ok = results.flatMap((r) => (r.status === 'fulfilled' ? [r.value] : []));
    const failed = results.length - ok.length;
    findings.setData((prev) => {
      const map = new Map(ok.map((f) => [findingKey(f), f]));
      return (prev ?? []).map((f) => map.get(findingKey(f)) ?? f);
    });
    setBulkBusy(false);
    if (failed === 0) {
      setSelected(new Set());
      toast({ tone: 'success', message: `${plural(ok.length, 'finding')} → ${next.replace(/_/g, ' ')}` });
    } else {
      const firstErr = results.find((r): r is PromiseRejectedResult => r.status === 'rejected');
      toast({ tone: 'error', title: `${failed} of ${results.length} not updated`, message: errorMessage(firstErr?.reason) });
    }
  };

  const header = (
    <PageHeader
      eyebrow={scanFilter ? `analysis // findings // ${scanCode(Number(scanFilter))}` : 'analysis // findings'}
      title="Findings"
      description={
        scanFilter
          ? `Deduplicated findings from ${scanCode(Number(scanFilter))}.`
          : 'Triage, verify and remediate findings from local project scans and the latest run of each external target.'
      }
      actions={
        <>
          <IconButton label="Refresh findings" icon={<RefreshCw className={findings.refreshing ? 'animate-spin' : undefined} />} onClick={() => void findings.reload()} />
          <ButtonLink to="/scans/new" variant="primary" leadingIcon={<Play />}>
            New scan
          </ButtonLink>
        </>
      }
    />
  );

  if (findings.loading) {
    return (
      <>
        {header}
        <Skeleton label="loading findings" lines={6} />
      </>
    );
  }

  if (!findings.data) {
    return (
      <>
        {header}
        <ErrorState message={`${findings.error ?? 'No data'}. Is the backend running?`} onRetry={() => void findings.reload()} />
      </>
    );
  }

  const noneAtAll = all.length === 0 && !debounced;

  return (
    <div className="flex flex-col gap-4 pb-20">
      {header}

      {scanFilter && (
        <div className="-mt-2 flex items-center gap-2">
          <Badge tone="outline" className="h-6">
            scan = {scanCode(Number(scanFilter))}
            <button type="button" aria-label="Remove scan filter" onClick={() => setParam('scan_id', null)} className="ml-1 text-fg-subtle hover:text-fg">
              <X className="h-3 w-3" />
            </button>
          </Badge>
        </div>
      )}

      {noneAtAll ? (
        <EmptyState
          code="0 FINDINGS"
          title={scanFilter ? 'This scan produced no findings' : 'No findings yet'}
          description="Findings show up here once a scan has run and its tool output has been normalised."
          action={
            <ButtonLink to="/scans/new" variant="primary" leadingIcon={<Play />}>
              Start a scan
            </ButtonLink>
          }
        />
      ) : (
        <>
          <FilterBar
            activeCount={activeFilters}
            onClear={clearFilters}
            trailing={
              <span className="font-mono text-2xs tabular text-fg-subtle">
                {rows.length}/{all.length} shown{findings.error ? ' · refresh failed' : ''}
                {externalError ? ' · external findings unavailable' : ''}
              </span>
            }
          >
            <SearchInput ref={searchRef} value={search} onChange={setSearch} shortcut="/" label="Search findings" placeholder="title, path, CWE…" className="w-full sm:w-64" />
            <FilterChips<Severity>
              label="Severity"
              selected={severities}
              onChange={setSeverities}
              options={SEVERITIES.map((s) => ({
                value: s.key,
                label: (
                  <>
                    <SeverityDot severity={s.key} size={8} />
                    {s.short}
                  </>
                ),
              }))}
            />
            <div className="w-40">
              <Select aria-label="Status" value={status} onChange={(e) => setStatus(e.target.value)}>
                <option value="">any status</option>
                {FINDING_STATUSES.map((s) => (
                  <option key={s} value={s}>
                    {s.replace(/_/g, ' ')}
                  </option>
                ))}
              </Select>
            </div>
            <div className="w-40">
              <Select aria-label="Tool" value={tool} onChange={(e) => setTool(e.target.value)}>
                <option value="">any tool</option>
                {tools.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </Select>
            </div>
            {!scanFilter && (
              <div className="w-36">
                <Select aria-label="Source" value={source} onChange={(e) => setSource(e.target.value as '' | FindingSource)}>
                  <option value="">any source</option>
                  <option value="local">local projects</option>
                  <option value="external">external targets</option>
                </Select>
              </div>
            )}
            <div className="w-32">
              <Select aria-label="First seen" value={since} onChange={(e) => setSince(e.target.value as Since)}>
                <option value="all">any time</option>
                <option value="24h">last 24h</option>
                <option value="7d">last 7 days</option>
                <option value="30d">last 30 days</option>
              </Select>
            </div>
          </FilterBar>

          <Table
            label="Findings"
            columns={COLUMNS}
            rows={rows}
            rowKey={findingKey}
            selected={selected}
            onSelectedChange={setSelected}
            activeKey={current ? findingKey(current) : null}
            onRowClick={openFinding}
            initialSort={{ key: 'severity', dir: 'desc' }}
            dense
            virtualize={{ rowHeight: 49 }}
            maxHeight="calc(100vh - 290px)"
            empty={
              <EmptyState
                code="0 MATCHES"
                title="No findings match these filters"
                description={debounced ? `Nothing matches “${debounced}”.` : 'Loosen a filter to see more.'}
                action={
                  <Button size="sm" onClick={clearFilters}>
                    Clear filters
                  </Button>
                }
                className="border-0"
              />
            }
          />
          <p className="font-mono text-2xs text-fg-subtle">
            Click a row for detail · shift-click to select a range · <span className="text-fg-muted">/</span> search · <span className="text-fg-muted">esc</span> close
          </p>
        </>
      )}

      {selected.size > 0 && (
        <div
          role="region"
          aria-label="Bulk actions"
          className="fixed inset-x-0 bottom-4 z-40 mx-auto flex w-[min(760px,calc(100vw-2rem))] animate-ca-rise flex-wrap items-center gap-2 rounded-md border border-line-strong bg-surface-3 px-3 py-2 shadow-inner-glow"
        >
          <span className="mr-1 font-mono text-xs tabular text-fg">
            <span className="text-crimson-fg">{selected.size}</span> selected
          </span>
          <Button size="sm" variant="secondary" disabled={bulkBusy} onClick={() => void bulkSetStatus('false_positive')}>
            False positive
          </Button>
          <Button size="sm" variant="primary" leadingIcon={<Wrench />} disabled={bulkBusy} onClick={() => void bulkSetStatus('in_remediation')}>
            Remediate
          </Button>
          <div className="w-40">
            <Select
              aria-label="Set status for selected findings"
              value=""
              disabled={bulkBusy}
              onChange={(e) => {
                if (e.target.value) void bulkSetStatus(e.target.value);
              }}
            >
              <option value="">set status…</option>
              {FINDING_STATUSES.map((s) => (
                <option key={s} value={s}>
                  {s.replace(/_/g, ' ')}
                </option>
              ))}
            </Select>
          </div>
          <Button size="sm" variant="ghost" className="ml-auto" disabled={bulkBusy} onClick={() => setSelected(new Set())}>
            Clear
          </Button>
        </div>
      )}

      <FindingDrawer finding={current} onClose={closeFinding} onChanged={replaceFinding} />
    </div>
  );
}
