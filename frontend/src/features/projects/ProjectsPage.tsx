import { useMemo, useState, type FormEvent, type ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { FolderGit2, FolderPlus, Globe, Play, Plus, Server, Trash2 } from 'lucide-react';
import { api } from '../../services/api';
import type { Finding, Project, Scan, Target } from '../../types';
import { useAsync } from '../../lib/hooks/useAsync';
import { errorMessage, parseDate, plural, relativeTime, scanCode } from '../../lib/format';
import { severityMeta } from '../../lib/severity';
import { cn } from '../../lib/cn';
import {
  Badge,
  Button,
  ButtonLink,
  EmptyState,
  ErrorState,
  Field,
  IconButton,
  Input,
  Modal,
  PageHeader,
  Select,
  Skeleton,
  StatusDot,
  useToast,
} from '../../components/ui';

type TargetType = Target['target_type'];

const TARGET_ICON: Record<TargetType, ReactNode> = {
  web_app: <Globe aria-hidden className="h-3.5 w-3.5" />,
  local_host: <Server aria-hidden className="h-3.5 w-3.5" />,
  source_dir: <FolderGit2 aria-hidden className="h-3.5 w-3.5" />,
};

const TARGET_LABEL: Record<TargetType, string> = { web_app: 'web app', local_host: 'host', source_dir: 'source' };

/** Severity weights for the open-finding risk score. */
const WEIGHT: Record<string, number> = { Critical: 10, High: 5, Medium: 2, Low: 1, Informational: 0 };
const OPEN = new Set(['open', 'confirmed', 'in_remediation']);

function riskScore(findings: Finding[]): number {
  const raw = findings.filter((f) => OPEN.has(f.status)).reduce((s, f) => s + (WEIGHT[severityMeta(f.severity).key] ?? 0), 0);
  // Saturating curve: 10 weighted points ≈ 18, 50 ≈ 63, 100 ≈ 86, never quite 100.
  return Math.round(100 * (1 - Math.exp(-raw / 50)));
}

function RiskMeter({ score }: { score: number }) {
  const segments = 10;
  const on = Math.ceil(score / 10);
  return (
    <div className="flex items-center gap-2" aria-label={`Risk score ${score} of 100`} role="img">
      <div className="flex gap-0.5" aria-hidden>
        {Array.from({ length: segments }, (_, i) => (
          <span key={i} className={cn('h-2.5 w-1.5', i < on ? (score >= 50 ? 'bg-crimson-bright' : 'bg-fg-muted') : 'bg-surface-3')} />
        ))}
      </div>
      <span className={cn('font-mono text-xs tabular', score >= 50 ? 'text-crimson-fg' : 'text-fg')}>{score}</span>
    </div>
  );
}

function projectKind(p: Project): string {
  const kinds = new Set<string>();
  if (p.source_path) kinds.add('source');
  p.targets.forEach((t) => kinds.add(TARGET_LABEL[t.target_type]));
  return [...kinds].join(' + ') || 'empty';
}

interface ProjectCardProps {
  project: Project;
  lastScan: Scan | undefined;
  risk: number;
  onAddTarget: () => void;
  onDeleteTarget: (t: Target) => void;
  onDelete: () => void;
}

function ProjectCard({ project: p, lastScan, risk, onAddTarget, onDeleteTarget, onDelete }: ProjectCardProps) {
  const langs = (p.tech_stack.languages ?? []).map((l) => l.name);
  const fws = p.tech_stack.frameworks ?? [];
  return (
    <article className="corner-ticks group flex flex-col rounded-md border border-line bg-surface-2 shadow-inner-glow transition-colors duration-fast hover:border-crimson-bright/60" aria-labelledby={`p-${p.id}`}>
      <header className="flex items-start justify-between gap-3 border-b border-dashed border-line-strong px-4 py-3">
        <div className="min-w-0">
          <div className="label-mono mb-1">{projectKind(p)}</div>
          <h2 id={`p-${p.id}`} className="flex items-center gap-2 truncate font-mono text-md font-semibold text-fg">
            <FolderGit2 aria-hidden className="h-4 w-4 shrink-0 text-fg-subtle" />
            {p.name}
          </h2>
          <p className="mt-1 line-clamp-2 text-xs text-fg-muted">{p.description || 'No description.'}</p>
        </div>
        <IconButton label={`Delete project ${p.name}`} icon={<Trash2 />} size="sm" variant="ghost" className="hover:text-crimson-fg" onClick={onDelete} />
      </header>

      <div className="flex flex-1 flex-col gap-4 px-4 py-3">
        <dl className="grid grid-cols-3 gap-3">
          <div>
            <dt className="label-mono">risk</dt>
            <dd className="mt-1">
              <RiskMeter score={risk} />
            </dd>
          </div>
          <div>
            <dt className="label-mono">findings</dt>
            <dd className="mt-1 font-mono text-xs tabular text-fg">{p.findings_count}</dd>
          </div>
          <div>
            <dt className="label-mono">last scan</dt>
            <dd className="mt-1 truncate font-mono text-xs text-fg">
              {lastScan ? (
                <Link to={`/scans/${lastScan.id}`} className="hover:text-crimson-fg">
                  {relativeTime(lastScan.created_at)}
                </Link>
              ) : (
                <span className="text-fg-subtle">never</span>
              )}
            </dd>
          </div>
        </dl>

        {(langs.length > 0 || fws.length > 0) && (
          <div className="flex flex-wrap gap-1">
            {langs.map((l) => (
              <Badge key={`l-${l}`} tone="outline" className="normal-case tracking-normal">
                {l}
              </Badge>
            ))}
            {fws.map((f) => (
              <Badge key={`f-${f}`} tone="neutral" className="normal-case tracking-normal">
                {f}
              </Badge>
            ))}
          </div>
        )}

        <section aria-label={`${p.name} targets`}>
          <div className="mb-1.5 flex items-center justify-between">
            <h3 className="label-mono">targets · {p.targets.length + (p.source_path ? 1 : 0)}</h3>
            <button type="button" onClick={onAddTarget} className="inline-flex items-center gap-1 font-mono text-2xs uppercase tracking-wider text-fg-subtle hover:text-fg">
              <Plus aria-hidden className="h-3 w-3" /> add
            </button>
          </div>
          <ul className="flex flex-col">
            {p.source_path && (
              <li className="flex items-center gap-2 border-b border-dashed border-line py-1.5 last:border-b-0">
                <span className="text-fg-subtle">{TARGET_ICON.source_dir}</span>
                <span className="min-w-0 flex-1 truncate font-mono text-2xs text-fg">{p.source_path}</span>
                <Badge tone="emerald">allowed</Badge>
              </li>
            )}
            {p.targets.map((t) => (
              <li key={t.id} className="flex items-center gap-2 border-b border-dashed border-line py-1.5 last:border-b-0">
                <span className="text-fg-subtle">{TARGET_ICON[t.target_type]}</span>
                <span className="min-w-0 flex-1 truncate">
                  <span className="text-xs text-fg">{t.name}</span> <span className="font-mono text-2xs text-fg-subtle">{t.value}</span>
                </span>
                {t.authorized ? <Badge tone="emerald">allowed</Badge> : <Badge tone="crimson">blocked</Badge>}
                <IconButton label={`Remove target ${t.name}`} icon={<Trash2 />} size="sm" className="h-6 w-6 hover:text-crimson-fg" onClick={() => onDeleteTarget(t)} />
              </li>
            ))}
            {!p.source_path && p.targets.length === 0 && <li className="py-1.5 font-mono text-2xs text-fg-subtle">// no targets yet</li>}
          </ul>
        </section>
      </div>

      <footer className="flex items-center justify-between gap-2 border-t border-dashed border-line-strong px-4 py-2.5">
        <span className="font-mono text-2xs text-fg-subtle">
          {plural(p.scans_count, 'scan')}
          {lastScan && ` · last ${scanCode(lastScan.id)}`}
        </span>
        <ButtonLink to={`/scans/new?project_id=${p.id}`} size="sm" variant="secondary" leadingIcon={<Play />}>
          Scan
        </ButtonLink>
      </footer>
    </article>
  );
}

type Confirm = { kind: 'project'; project: Project } | { kind: 'target'; target: Target } | null;

export function ProjectsPage() {
  const { toast } = useToast();
  const data = useAsync(
    () => Promise.all([api.getProjects(), api.getScans().catch(() => [] as Scan[]), api.getFindings({}).catch(() => [] as Finding[]), api.getWorkspaceDirs().catch(() => [])]),
    []
  );
  const [projects, scans, findings, dirs] = data.data ?? [[], [], [], []];

  const [createOpen, setCreateOpen] = useState(false);
  const [form, setForm] = useState({ name: '', description: '', source_path: '' });
  const [targetFor, setTargetFor] = useState<Project | null>(null);
  const [tForm, setTForm] = useState<{ name: string; target_type: 'web_app' | 'local_host'; value: string }>({ name: '', target_type: 'web_app', value: 'http://localhost:3000' });
  const [confirm, setConfirm] = useState<Confirm>(null);
  const [busy, setBusy] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  const lastScanBy = useMemo(() => {
    const m = new Map<number, Scan>();
    for (const s of scans) {
      const cur = m.get(s.project_id);
      if (!cur || (parseDate(s.created_at)?.getTime() ?? 0) > (parseDate(cur.created_at)?.getTime() ?? 0)) m.set(s.project_id, s);
    }
    return m;
  }, [scans]);

  const riskBy = useMemo(() => {
    const groups = new Map<number, Finding[]>();
    findings.forEach((f) => groups.set(f.project_id, [...(groups.get(f.project_id) ?? []), f]));
    return new Map([...groups].map(([k, v]) => [k, riskScore(v)]));
  }, [findings]);

  const run = async (fn: () => Promise<unknown>, ok: string) => {
    setBusy(true);
    setFormError(null);
    try {
      await fn();
      toast({ tone: 'success', message: ok });
      await data.reload();
      return true;
    } catch (e) {
      setFormError(errorMessage(e));
      return false;
    } finally {
      setBusy(false);
    }
  };

  const create = async (e: FormEvent) => {
    e.preventDefault();
    const ok = await run(() => api.createProject({ name: form.name.trim(), description: form.description.trim(), source_path: form.source_path || null }), `Project “${form.name.trim()}” created.`);
    if (ok) {
      setCreateOpen(false);
      setForm({ name: '', description: '', source_path: '' });
    }
  };

  const addTarget = async (e: FormEvent) => {
    e.preventDefault();
    if (!targetFor) return;
    const ok = await run(() => api.addTarget(targetFor.id, { name: tForm.name.trim() || 'Local target', target_type: tForm.target_type, value: tForm.value.trim() }), `Target added to ${targetFor.name}.`);
    if (ok) setTargetFor(null);
  };

  const doConfirm = async () => {
    if (!confirm) return;
    const ok =
      confirm.kind === 'project'
        ? await run(() => api.deleteProject(confirm.project.id), `Project “${confirm.project.name}” deleted.`)
        : await run(() => api.deleteTarget(confirm.target.id), `Target “${confirm.target.name}” removed.`);
    // on failure the dialog stays open and shows the error
    if (ok) setConfirm(null);
  };

  const header = (
    <PageHeader
      eyebrow="operations // projects"
      title="Projects"
      description="Workspace folders and local targets. Anything outside localhost and agent_workspace/ is blocked by policy."
      actions={
        <Button
          variant="primary"
          leadingIcon={<FolderPlus />}
          onClick={() => {
            setFormError(null);
            setCreateOpen(true);
          }}
        >
          New project
        </Button>
      }
    />
  );

  return (
    <div className="flex flex-col gap-6">
      {header}

      {data.loading ? (
        <Skeleton label="loading projects" lines={4} />
      ) : !data.data ? (
        <ErrorState message={`${data.error ?? 'No data'}. Is the backend running?`} onRetry={() => void data.reload()} />
      ) : projects.length === 0 ? (
        <EmptyState
          code="0 PROJECTS"
          title="No projects yet"
          description="Put a codebase under agent_workspace/projects/ and create a project for it, or register a local URL."
          action={
            <Button variant="primary" leadingIcon={<FolderPlus />} onClick={() => setCreateOpen(true)}>
              New project
            </Button>
          }
        />
      ) : (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 2xl:grid-cols-3">
          {projects.map((p) => (
            <ProjectCard
              key={p.id}
              project={p}
              lastScan={lastScanBy.get(p.id)}
              risk={riskBy.get(p.id) ?? 0}
              onAddTarget={() => {
                setFormError(null);
                setTForm({ name: '', target_type: 'web_app', value: 'http://localhost:3000' });
                setTargetFor(p);
              }}
              onDeleteTarget={(t) => setConfirm({ kind: 'target', target: t })}
              onDelete={() => setConfirm({ kind: 'project', project: p })}
            />
          ))}
        </div>
      )}

      <p className="flex items-center gap-2 font-mono text-2xs text-fg-subtle">
        <StatusDot tone="ok" /> allowed by target policy
        <StatusDot tone="risk" className="ml-3" /> blocked: scans refuse it
        <span className="ml-3">risk 0–100 from weighted open findings (crit 10 · high 5 · med 2 · low 1)</span>
      </p>

      <Modal
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        eyebrow="projects // new"
        title="New project"
        footer={
          <>
            <Button variant="ghost" onClick={() => setCreateOpen(false)}>
              Cancel
            </Button>
            <Button variant="primary" type="submit" form="create-project" loading={busy} disabled={!form.name.trim()}>
              Create project
            </Button>
          </>
        }
      >
        <form id="create-project" onSubmit={create} className="flex flex-col gap-4">
          <Field label="Name">{({ id }) => <Input id={id} required autoFocus value={form.name} onChange={(e) => setForm((f) => ({ ...f, name: e.target.value }))} placeholder="vulnerable_sample_app" />}</Field>
          <Field label="Source folder" hint="Only folders inside agent_workspace/projects/ are listed.">
            {({ id, describedBy }) => (
              <Select id={id} aria-describedby={describedBy} value={form.source_path} onChange={(e) => setForm((f) => ({ ...f, source_path: e.target.value }))}>
                <option value="">none (URL / host targets only)</option>
                {dirs.map((d) => (
                  <option key={d.path} value={d.path}>
                    {d.name}
                  </option>
                ))}
              </Select>
            )}
          </Field>
          <Field label="Description">{({ id }) => <Input id={id} value={form.description} onChange={(e) => setForm((f) => ({ ...f, description: e.target.value }))} placeholder="Scope and notes" />}</Field>
          {formError && <p role="alert" className="font-mono text-xs text-crimson-fg">! {formError}</p>}
        </form>
      </Modal>

      <Modal
        open={targetFor !== null}
        onClose={() => setTargetFor(null)}
        eyebrow={`projects // ${targetFor?.name ?? ''}`}
        title="Add target"
        description="Local targets only: localhost, 127.0.0.1 or ::1. Others are saved as blocked."
        footer={
          <>
            <Button variant="ghost" onClick={() => setTargetFor(null)}>
              Cancel
            </Button>
            <Button variant="primary" type="submit" form="add-target" loading={busy} disabled={!tForm.value.trim()}>
              Add target
            </Button>
          </>
        }
      >
        <form id="add-target" onSubmit={addTarget} className="flex flex-col gap-4">
          <Field label="Name">{({ id }) => <Input id={id} autoFocus value={tForm.name} onChange={(e) => setTForm((f) => ({ ...f, name: e.target.value }))} placeholder="Juice Shop" />}</Field>
          <Field label="Type">
            {({ id }) => (
              <Select
                id={id}
                value={tForm.target_type}
                onChange={(e) => {
                  const t = e.target.value === 'local_host' ? 'local_host' : 'web_app';
                  setTForm((f) => ({ ...f, target_type: t, value: t === 'local_host' ? '127.0.0.1' : 'http://localhost:3000' }));
                }}
              >
                <option value="web_app">web app (URL)</option>
                <option value="local_host">host / IP</option>
              </Select>
            )}
          </Field>
          <Field label="Address">{({ id }) => <Input id={id} required className="font-mono" value={tForm.value} onChange={(e) => setTForm((f) => ({ ...f, value: e.target.value }))} />}</Field>
          {formError && <p role="alert" className="font-mono text-xs text-crimson-fg">! {formError}</p>}
        </form>
      </Modal>

      <Modal
        open={confirm !== null}
        onClose={() => setConfirm(null)}
        tone="danger"
        size="sm"
        eyebrow="confirm // delete"
        title={confirm?.kind === 'project' ? `Delete ${confirm.project.name}?` : `Remove ${confirm?.kind === 'target' ? confirm.target.name : ''}?`}
        description={
          confirm?.kind === 'project'
            ? `Deletes the project with ${plural(confirm.project.scans_count, 'scan')} and ${plural(confirm.project.findings_count, 'finding')}. Files on disk are not touched. This cannot be undone.`
            : 'The target is removed from this project. Past scans keep their results.'
        }
        footer={
          <>
            <Button variant="ghost" onClick={() => setConfirm(null)}>
              Cancel
            </Button>
            <Button variant="primary" loading={busy} onClick={doConfirm}>
              {confirm?.kind === 'project' ? 'Delete project' : 'Remove target'}
            </Button>
          </>
        }
      >
        {formError && <p role="alert" className="font-mono text-xs text-crimson-fg">! {formError}</p>}
      </Modal>
    </div>
  );
}
