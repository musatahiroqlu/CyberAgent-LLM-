import { useEffect, useRef, useState, type ReactNode } from 'react';
import { Download, Plus, RefreshCw, ShieldAlert, Trash2 } from 'lucide-react';
import {
  Badge,
  Button,
  Callout,
  Card,
  ChatBubble,
  Checkbox,
  CodeBlock,
  DiffViewer,
  Drawer,
  EmptyState,
  ErrorState,
  Field,
  FilterBar,
  FilterChips,
  IconButton,
  Input,
  Kbd,
  KbdCombo,
  Modal,
  PageHeader,
  Panel,
  Progress,
  SearchInput,
  SegmentedProgress,
  Select,
  SeverityBadge,
  SeverityDot,
  Skeleton,
  Sparkline,
  StatusBadge,
  StatusPill,
  Steps,
  TabPanel,
  Table,
  Tabs,
  Terminal,
  Textarea,
  ToolBadge,
  Tooltip,
  Trend,
  classifyLogLine,
  useToast,
  type Column,
  type RowKey,
  type TerminalLine,
  type HunkDecision,
  reviewSummary,
} from '../../components/ui';
import { MOD_LABEL } from '../../lib/hooks/useHotkeys';
import { SEVERITIES } from '../../lib/severity';
import type { Severity } from '../../types';

/* ------------------------------------------------------------------ */
/* Demo fixtures: illustrative only, never sent to the backend.         */
/* ------------------------------------------------------------------ */

interface DemoRow {
  id: number;
  severity: Severity;
  title: string;
  location: string;
  tool: string;
  status: string;
}

const DEMO_ROWS: DemoRow[] = [
  { id: 101, severity: 'Critical', title: 'Hard-coded AWS access key', location: 'app/config.py:14', tool: 'gitleaks', status: 'open' },
  { id: 102, severity: 'High', title: 'SQL query built from user input', location: 'app/db.py:88', tool: 'semgrep', status: 'confirmed' },
  { id: 103, severity: 'Medium', title: 'Missing Content-Security-Policy header', location: 'http://127.0.0.1:5000/', tool: 'http_inspector', status: 'in_remediation' },
  { id: 104, severity: 'Low', title: 'Outdated dependency: requests 2.19', location: 'requirements.txt:3', tool: 'dependency_analyzer', status: 'fixed' },
  { id: 105, severity: 'Informational', title: 'Server banner discloses version', location: 'http://127.0.0.1:5000/', tool: 'http_inspector', status: 'false_positive' },
];

const DEMO_DIFF = `--- a/app/db.py
+++ b/app/db.py
@@ -85,7 +85,8 @@ def find_user(conn, username):
     cursor = conn.cursor()
-    query = f"SELECT * FROM users WHERE name = '{username}'"
-    cursor.execute(query)
+    query = "SELECT * FROM users WHERE name = ?"
+    cursor.execute(query, (username,))
     row = cursor.fetchone()
+    # parameterised: user input never reaches the SQL parser
     return row
@@ -120,4 +121,4 @@ def search(conn, term):
     cursor = conn.cursor()
-    cursor.execute("SELECT * FROM items WHERE name LIKE '%" + term + "%'")
+    cursor.execute("SELECT * FROM items WHERE name LIKE ?", (f"%{term}%",))
     return cursor.fetchall()`;

const DEMO_CODE = `import os

AWS_REGION = "eu-central-1"
AWS_ACCESS_KEY_ID = "AKIA[REDACTED]"
AWS_SECRET = os.environ.get("AWS_SECRET", "[REDACTED]")

def client():
    return boto3.client("s3", region_name=AWS_REGION)`;

const LOG_SAMPLES = [
  '[planner] building assessment plan for vulnerable_sample_app',
  '[semgrep] running 42 local rules',
  '[semgrep] found 3 results in app/db.py',
  '[gitleaks] scanning 118 files',
  '[gitleaks] WARNING: .env file skipped by policy',
  '[trivy] ERROR: offline vulnerability DB not found',
  '[normalize] deduplicated 7 findings into 5',
  '[ai] triage completed (hypothesis)',
];

const COLUMNS: Column<DemoRow>[] = [
  { key: 'sev', header: 'Sev', width: 'w-28', cell: (r) => <SeverityBadge severity={r.severity} compact />, sortValue: (r) => SEVERITIES.find((s) => s.key === r.severity)?.rank ?? 0 },
  { key: 'title', header: 'Title', cell: (r) => <span className="text-fg">{r.title}</span>, sortValue: (r) => r.title },
  { key: 'loc', header: 'Location', mono: true, cell: (r) => <span className="text-fg-muted">{r.location}</span> },
  { key: 'tool', header: 'Tool', cell: (r) => <ToolBadge tool={r.tool} /> },
  { key: 'status', header: 'Status', cell: (r) => <StatusBadge status={r.status} />, sortValue: (r) => r.status },
];

/* ------------------------------------------------------------------ */

function Section({ id, eyebrow, title, children }: { id: string; eyebrow: string; title: string; children: ReactNode }) {
  return (
    <Panel id={id} eyebrow={eyebrow} title={title} className="scroll-mt-20">
      {children}
    </Panel>
  );
}

function Swatch({ name, cssVar, note }: { name: string; cssVar: string; note?: string }) {
  return (
    <div className="flex items-center gap-3">
      <span className="h-8 w-8 shrink-0 rounded-sm border border-line-strong" style={{ background: `rgb(var(${cssVar}))` }} />
      <div className="min-w-0">
        <div className="truncate font-mono text-xs text-fg">{name}</div>
        <div className="truncate font-mono text-2xs text-fg-subtle">{note ?? cssVar}</div>
      </div>
    </div>
  );
}

export function UiKitPage() {
  const { toast } = useToast();
  const [modalOpen, setModalOpen] = useState(false);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [tab, setTab] = useState<'overview' | 'evidence' | 'ai'>('overview');
  const [search, setSearch] = useState('');
  const [sevFilter, setSevFilter] = useState<Severity[]>(['Critical', 'High']);
  const [selected, setSelected] = useState<Set<RowKey>>(new Set());
  const [activeRow, setActiveRow] = useState<RowKey | null>(null);
  const [agree, setAgree] = useState(false);
  const [decisions, setDecisions] = useState<Partial<Record<number, HunkDecision>>>({});
  const review = reviewSummary(DEMO_DIFF, decisions);
  const [streaming, setStreaming] = useState(false);
  const [lines, setLines] = useState<TerminalLine[]>(() =>
    LOG_SAMPLES.slice(0, 4).map((text, i) => ({ id: i, text, level: classifyLogLine(text), time: `12:04:0${i}` }))
  );
  const seq = useRef(lines.length);

  useEffect(() => {
    if (!streaming) return;
    const t = window.setInterval(() => {
      seq.current += 1;
      const text = LOG_SAMPLES[seq.current % LOG_SAMPLES.length];
      const s = String(seq.current % 60).padStart(2, '0');
      setLines((prev) => [...prev.slice(-299), { id: seq.current, text, level: classifyLogLine(text), time: `12:05:${s}` }]);
    }, 350);
    return () => window.clearInterval(t);
  }, [streaming]);

  const rows = DEMO_ROWS.filter(
    (r) => (sevFilter.length === 0 || sevFilter.includes(r.severity)) && (!search || r.title.toLowerCase().includes(search.toLowerCase()))
  );

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        eyebrow="system // ui-kit"
        title="Interface primitives"
        description="Every building block of the console in one place, in the current theme. Fixtures on this page are demo data."
        actions={
          <Button variant="primary" leadingIcon={<Plus />} onClick={() => toast({ tone: 'success', title: 'Primary action', message: 'Toast fired from the page header.' })}>
            Primary action
          </Button>
        }
      />

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        <Section id="tokens" eyebrow="00" title="Colour tokens">
          <div className="grid grid-cols-2 gap-4 sm:grid-cols-3">
            <Swatch name="crimson" cssVar="--crimson" note="#670018" />
            <Swatch name="crimson-bright" cssVar="--crimson-bright" note="#B3243F · active" />
            <Swatch name="crimson-dim" cssVar="--crimson-dim" />
            <Swatch name="emerald" cssVar="--emerald" note="#00674F" />
            <Swatch name="emerald-bright" cssVar="--emerald-bright" note="#00A67E · live" />
            <Swatch name="emerald-dim" cssVar="--emerald-dim" />
            <Swatch name="canvas" cssVar="--bg-canvas" />
            <Swatch name="surface-1" cssVar="--bg-surface-1" />
            <Swatch name="surface-2" cssVar="--bg-surface-2" />
            <Swatch name="surface-3" cssVar="--bg-surface-3" />
            <Swatch name="line" cssVar="--line" />
            <Swatch name="line-strong" cssVar="--line-strong" />
          </div>
          <hr className="divider-dashed my-4" />
          <div className="label-mono mb-3">Severity · shape + colour</div>
          <div className="flex flex-wrap gap-4">
            {SEVERITIES.map((s) => (
              <span key={s.key} className="flex items-center gap-2 font-mono text-xs text-fg">
                <SeverityDot severity={s.key} size={12} />
                {s.label}
                <span className="text-fg-subtle">({s.shape})</span>
              </span>
            ))}
          </div>
        </Section>

        <Section id="type" eyebrow="01" title="Typography">
          <div className="flex flex-col gap-3">
            <div className="label-mono">label // 11px mono uppercase</div>
            <div className="font-mono text-2xl font-semibold tabular text-fg">1,284</div>
            <h3 className="font-mono text-xl font-semibold text-fg">Heading 28 mono</h3>
            <div className="font-mono text-lg text-fg">Heading 20 mono</div>
            <p className="text-md text-fg">Body 16: IBM Plex Sans, falls back to Inter.</p>
            <p className="text-base text-fg-muted">Body 14 muted: findings stay grounded in tool evidence.</p>
            <p className="text-xs text-fg-subtle">Caption 12 subtle: last checked 12:04:31.</p>
            <code className="font-mono text-xs text-fg">src/app/db.py:88 · CWE-89 · priority 8.7</code>
          </div>
        </Section>

        <Section id="buttons" eyebrow="02" title="Buttons">
          <div className="flex flex-col gap-4">
            <div className="flex flex-wrap items-center gap-2">
              <Button variant="primary">Start scan</Button>
              <Button variant="secondary">Verify fix</Button>
              <Button variant="ghost">Cancel</Button>
              <Button variant="danger" leadingIcon={<Trash2 />}>
                Delete
              </Button>
              <Button variant="primary" loading>
                Running
              </Button>
              <Button disabled>Disabled</Button>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button size="sm" variant="secondary" leadingIcon={<Download />}>
                Small
              </Button>
              <Button size="lg" variant="primary">
                Large
              </Button>
              <IconButton label="Refresh" icon={<RefreshCw />} />
              <IconButton label="Refresh (outlined)" variant="secondary" icon={<RefreshCw />} />
              <IconButton label="Toggle pinned" icon={<ShieldAlert />} pressed />
            </div>
          </div>
        </Section>

        <Section id="badges" eyebrow="03" title="Badges & status">
          <div className="flex flex-col gap-4">
            <div className="flex flex-wrap gap-2">
              {SEVERITIES.map((s) => (
                <SeverityBadge key={s.key} severity={s.key} />
              ))}
            </div>
            <div className="flex flex-wrap gap-2">
              {['running', 'completed', 'failed', 'pending', 'still_present', 'verified_fixed', 'proposed', 'rolled_back'].map((s) => (
                <StatusBadge key={s} status={s} />
              ))}
            </div>
            <div className="flex flex-wrap gap-2">
              <StatusPill status="running" label="live" />
              <StatusPill status="verified" />
              <StatusPill status="blocked" />
              <StatusPill status="partial" />
              <StatusPill status="queued" />
            </div>
            <div className="flex flex-wrap gap-2">
              <ToolBadge tool="semgrep" />
              <ToolBadge tool="gitleaks" />
              <Badge tone="crimson">blocked</Badge>
              <Badge tone="emerald">allowlisted</Badge>
              <Badge tone="outline">hypothesis</Badge>
            </div>
          </div>
        </Section>

        <Section id="inputs" eyebrow="04" title="Inputs">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <Field label="Project name" hint="Shown in reports.">
              {({ id, describedBy }) => <Input id={id} aria-describedby={describedBy} placeholder="vulnerable_sample_app" />}
            </Field>
            <Field label="Target" error="External targets are blocked by policy.">
              {({ id, describedBy, invalid }) => <Input id={id} aria-describedby={describedBy} aria-invalid={invalid} defaultValue="https://example.com" />}
            </Field>
            <Field label="Intensity">
              {({ id }) => (
                <Select id={id} defaultValue="standard">
                  <option value="light">light</option>
                  <option value="standard">standard</option>
                  <option value="deep">deep</option>
                </Select>
              )}
            </Field>
            <Field label="Notes">{({ id }) => <Textarea id={id} rows={2} placeholder="Scope notes…" />}</Field>
            <div className="flex flex-col gap-2 sm:col-span-2">
              <Checkbox label="I am authorised to test this target" checked={agree} onChange={(e) => setAgree(e.target.checked)} />
              <Checkbox label="Indeterminate (partial selection)" indeterminate checked={false} onChange={() => undefined} />
              <Checkbox label="Disabled" disabled />
            </div>
          </div>
        </Section>

        <Section id="tabs" eyebrow="05" title="Tabs · tooltip · keys">
          <Tabs
            label="Finding detail"
            value={tab}
            onChange={setTab}
            items={[
              { id: 'overview', label: 'Overview' },
              { id: 'evidence', label: 'Evidence', count: 3 },
              { id: 'ai', label: 'AI triage' },
            ]}
          />
          <TabPanel id="overview" active={tab === 'overview'} className="py-4 text-sm text-fg-muted">
            Arrow keys move between tabs; Home and End jump to the ends.
          </TabPanel>
          <TabPanel id="evidence" active={tab === 'evidence'} className="py-4 text-sm text-fg-muted">
            Three evidence blocks, all redacted before storage.
          </TabPanel>
          <TabPanel id="ai" active={tab === 'ai'} className="py-4 text-sm text-fg-muted">
            AI output is always labelled as a hypothesis.
          </TabPanel>
          <hr className="divider-dashed my-3" />
          <div className="flex flex-wrap items-center gap-4">
            <Tooltip content="Re-runs the detection tool against the patched file.">
              <Button size="sm">Hover or focus me</Button>
            </Tooltip>
            <span className="flex items-center gap-2 text-xs text-fg-muted">
              Palette <KbdCombo keys={[MOD_LABEL, 'K']} />
            </span>
            <span className="flex items-center gap-2 text-xs text-fg-muted">
              Findings <KbdCombo keys={['g', 'f']} />
            </span>
            <span className="flex items-center gap-2 text-xs text-fg-muted">
              Close <Kbd>esc</Kbd>
            </span>
          </div>
        </Section>

        <Section id="progress" eyebrow="06" title="Progress & steps">
          <div className="flex flex-col gap-5">
            <Progress label="Scan progress" value={62} showValue />
            <Progress label="Remediation risk" value={30} tone="crimson" showValue />
            <Progress label="Loading" />
            <SegmentedProgress label="Tools complete" total={6} done={3} failed={1} />
            <Steps
              label="Scan pipeline"
              items={[
                { id: 'plan', label: 'Planner', status: 'done' },
                { id: 'tool', label: 'Tools', status: 'active' },
                { id: 'norm', label: 'Normalize', status: 'pending' },
                { id: 'ai', label: 'AI triage', status: 'pending' },
              ]}
            />
            <Steps
              label="Scan pipeline (detailed)"
              orientation="vertical"
              items={[
                { id: 'plan', label: 'Planner', status: 'done', meta: '0.4s', detail: 'plan: semgrep, gitleaks, trivy' },
                { id: 'semgrep', label: 'semgrep', status: 'done', meta: '12.1s', detail: '3 results' },
                { id: 'trivy', label: 'trivy', status: 'error', meta: '1.2s', detail: 'offline DB not found' },
                { id: 'gitleaks', label: 'gitleaks', status: 'active', detail: 'scanning 118 files' },
                { id: 'zap', label: 'owasp_zap', status: 'skipped', detail: 'active scan not approved' },
              ]}
            />
          </div>
        </Section>

        <Section id="kpi" eyebrow="07" title="Cards · sparkline">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            {[
              { label: 'Open findings', value: 37, data: [52, 49, 47, 44, 45, 41, 37], delta: -4, tone: 'emerald' as const, good: 'down' as const },
              { label: 'Critical / high', value: 6, data: [2, 3, 3, 4, 5, 5, 6], delta: 1, tone: 'crimson' as const, good: 'down' as const },
            ].map((k) => (
              <Card key={k.label} interactive tabIndex={0} className="corner-ticks">
                <div className="label-mono">{k.label}</div>
                <div className="mt-2 flex items-end justify-between gap-3">
                  <span className="font-mono text-2xl font-semibold tabular text-fg">{k.value}</span>
                  <Sparkline data={k.data} tone={k.tone} label={`${k.label}, last 7 scans`} />
                </div>
                <div className="mt-2 flex items-center gap-2">
                  <Trend delta={k.delta} goodWhen={k.good} />
                  <span className="font-mono text-2xs text-fg-subtle">vs previous scan</span>
                </div>
              </Card>
            ))}
          </div>
        </Section>
      </div>

      <Section id="table" eyebrow="08" title="Filter bar · table">
        <div className="flex flex-col gap-3">
          <FilterBar
            activeCount={sevFilter.length + (search ? 1 : 0)}
            onClear={() => {
              setSevFilter([]);
              setSearch('');
            }}
            trailing={<span className="font-mono text-2xs tabular text-fg-subtle">{rows.length} rows · {selected.size} selected</span>}
          >
            <SearchInput value={search} onChange={setSearch} shortcut="/" placeholder="Search titles…" className="w-56" />
            <FilterChips<Severity>
              label="Severity"
              selected={sevFilter}
              onChange={setSevFilter}
              options={SEVERITIES.map((s) => ({ value: s.key, label: <><SeverityDot severity={s.key} size={8} />{s.short}</> }))}
            />
          </FilterBar>
          <Table
            label="Demo findings"
            columns={COLUMNS}
            rows={rows}
            rowKey={(r) => r.id}
            selected={selected}
            onSelectedChange={setSelected}
            activeKey={activeRow}
            onRowClick={(r) => setActiveRow(r.id)}
            initialSort={{ key: 'sev', dir: 'desc' }}
            empty={<EmptyState code="0 RESULTS" title="No findings match" description="Clear a filter to see more rows." />}
          />
          <p className="font-mono text-2xs text-fg-subtle">Shift-click a row or checkbox to select a range. Enter opens a row, Space toggles it.</p>
        </div>
      </Section>

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        <Section id="terminal" eyebrow="09" title="Terminal · log stream">
          <Terminal
            label="Demo scan log"
            title="scan // SCN-0042"
            lines={lines}
            height="260px"
            status={streaming ? <StatusPill status="running" label="live" /> : <StatusPill status="idle" label="paused" />}
          />
          <div className="mt-3 flex flex-wrap gap-2">
            <Button size="sm" variant={streaming ? 'danger' : 'secondary'} onClick={() => setStreaming((s) => !s)}>
              {streaming ? 'Stop stream' : 'Start stream'}
            </Button>
            <Button size="sm" variant="ghost" onClick={() => setLines([])}>
              Clear
            </Button>
          </div>
          <p className="mt-2 font-mono text-2xs text-fg-subtle">Scroll up while streaming: auto-scroll locks and a “new lines” button appears.</p>
        </Section>

        <Section id="code" eyebrow="10" title="Code block · redacted">
          <CodeBlock code={DEMO_CODE} filename="app/config.py" language="python" startLine={1} highlightLine={4} />
        </Section>
      </div>

      <Section id="diff" eyebrow="11" title="Diff viewer">
        <DiffViewer diff={DEMO_DIFF} review={{ decisions, onDecide: (h, d) => setDecisions((prev) => ({ ...prev, [h]: d })) }} />
        <div className="mt-3 flex flex-wrap items-center gap-3">
          <span className="font-mono text-2xs tabular text-fg-subtle">
            {review.accepted}/{review.total} accepted · {review.rejected} rejected · {review.pending} pending
          </span>
          <Button
            size="sm"
            variant="primary"
            className="ml-auto"
            disabled={!review.allAccepted}
            title={review.allAccepted ? undefined : 'Accept every hunk to enable'}
            onClick={() => setModalOpen(true)}
          >
            Approve & apply
          </Button>
        </div>
        <p className="mt-2 font-mono text-2xs text-fg-subtle">The backend applies a proposal as a whole, so every hunk must be accepted first. A rejected hunk means: reject the proposal.</p>
      </Section>

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        <Section id="chat" eyebrow="12" title="Chat bubbles">
          <div className="flex flex-col gap-3">
            <ChatBubble role="user">Which findings in the last scan are most likely exploitable?</ChatBubble>
            <ChatBubble
              role="assistant"
              hypothesis
              meta="dolphin3 · 2.1s"
              sources={[
                { id: 'f102', label: 'F-102', onClick: () => toast({ message: 'Would open finding F-102.' }) },
                { id: 'loc', label: 'app/db.py:88', onClick: () => toast({ message: 'Would open app/db.py:88.' }) },
              ]}
            >
              F-102 is the strongest candidate: the query string is built from a request parameter with no parameterisation. Confirm by checking whether
              the route is reachable without authentication.
            </ChatBubble>
            <ChatBubble role="assistant" pending />
          </div>
        </Section>

        <Section id="states" eyebrow="13" title="Empty · error · loading">
          <div className="flex flex-col gap-4">
            <EmptyState code="0 SCANS" title="No scans yet" description="Run a first assessment against a workspace project." action={<Button variant="primary" size="sm">New scan</Button>} />
            <ErrorState message="Backend unreachable at /api/dashboard (503)." onRetry={() => toast({ message: 'Retrying…' })} />
            <Skeleton label="loading findings" lines={3} />
            <Callout tone="risk" title="Backup required">
              Applying this patch edits a file on disk. A timestamped backup is written to agent_workspace/backups/ first.
            </Callout>
            <Callout tone="safe" title="Verified">
              semgrep no longer reports CWE-89 at app/db.py:88.
            </Callout>
          </div>
        </Section>
      </div>

      <Section id="overlays" eyebrow="14" title="Overlays · toast">
        <div className="flex flex-wrap gap-2">
          <Button onClick={() => setModalOpen(true)}>Open modal</Button>
          <Button onClick={() => setDrawerOpen(true)}>Open drawer</Button>
          <Button onClick={() => toast({ tone: 'success', title: 'Verified', message: 'Finding F-102 no longer reproduces.' })}>Success toast</Button>
          <Button onClick={() => toast({ tone: 'error', title: 'Scan failed', message: 'trivy exited with code 1.' })}>Error toast</Button>
          <Button onClick={() => toast({ message: 'Report queued: SCN-0042.html' })}>Info toast</Button>
        </div>
      </Section>

      <Modal
        open={modalOpen}
        onClose={() => setModalOpen(false)}
        eyebrow="confirm // destructive"
        title="Apply remediation?"
        description="This writes to app/db.py after creating a backup."
        tone="danger"
        footer={
          <>
            <Button variant="ghost" onClick={() => setModalOpen(false)}>
              Cancel
            </Button>
            <Button
              variant="primary"
              disabled={!agree}
              onClick={() => {
                setModalOpen(false);
                toast({ tone: 'success', message: 'Demo only: nothing was applied.' });
              }}
            >
              Approve & apply
            </Button>
          </>
        }
      >
        <Checkbox label="I reviewed the diff and want to apply it" checked={agree} onChange={(e) => setAgree(e.target.checked)} />
      </Modal>

      <Drawer
        open={drawerOpen}
        onClose={() => setDrawerOpen(false)}
        eyebrow="F-102 · semgrep"
        title="SQL query built from user input"
        footer={
          <>
            <Button variant="primary" size="sm">
              Remediate
            </Button>
            <Button variant="secondary" size="sm">
              Verify
            </Button>
          </>
        }
      >
        <div className="flex flex-col gap-4">
          <div className="flex flex-wrap gap-2">
            <SeverityBadge severity="High" />
            <StatusBadge status="confirmed" />
            <ToolBadge tool="semgrep" />
          </div>
          <CodeBlock code={DEMO_CODE} filename="app/config.py" startLine={1} highlightLine={4} maxHeight="200px" />
          <Callout title="Hypothesis">AI triage suggests this is reachable from the /login route. Verify before acting.</Callout>
        </div>
      </Drawer>
    </div>
  );
}
