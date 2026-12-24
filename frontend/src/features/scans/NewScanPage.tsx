import { useEffect, useMemo, useState, type ReactNode } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { ArrowLeft, ArrowRight, FolderGit2, Globe, Play, Server } from 'lucide-react';
import { api } from '../../services/api';
import type { Project, Target, ToolStatus } from '../../types';
import { useAsync } from '../../lib/hooks/useAsync';
import { readScanPlan, type ScanPlan } from '../../lib/scanPlan';
import { errorMessage, scanCode } from '../../lib/format';
import { cn } from '../../lib/cn';
import {
  Badge,
  Button,
  ButtonLink,
  Callout,
  Checkbox,
  EmptyState,
  ErrorState,
  PageHeader,
  Panel,
  Skeleton,
  StatusDot,
  Steps,
  useToast,
  type StepItem,
} from '../../components/ui';

const CATEGORIES = [
  { id: 'sast', label: 'Static analysis (SAST)', desc: 'Source patterns: injection, unsafe APIs, crypto misuse.' },
  { id: 'dependency', label: 'Dependencies', desc: 'Known-vulnerable packages in requirements.txt / package.json.' },
  { id: 'secrets', label: 'Secrets', desc: 'Hard-coded keys, tokens and credentials in the tree.' },
  { id: 'config', label: 'Configuration', desc: 'Insecure framework and container settings.' },
  { id: 'web', label: 'Web application', desc: 'Headers, cookies and CORS on a local URL.' },
  { id: 'network', label: 'Network', desc: 'Open ports and services on a local host.' },
  { id: 'full', label: 'Full assessment', desc: 'Every category that applies to the target.' },
] as const;

const INTENSITIES = [
  { id: 'passive', label: 'Passive', desc: 'No active probing. Safest.' },
  { id: 'standard', label: 'Standard', desc: 'Default tool settings.' },
  { id: 'deep', label: 'Deep', desc: 'More rules and checks; slower.' },
] as const;
type Intensity = (typeof INTENSITIES)[number]['id'];

const WIZARD = ['Target', 'Tools', 'Plan', 'Authorize'] as const;

const TARGET_ICON: Record<Target['target_type'], ReactNode> = {
  web_app: <Globe aria-hidden className="h-4 w-4" />,
  local_host: <Server aria-hidden className="h-4 w-4" />,
  source_dir: <FolderGit2 aria-hidden className="h-4 w-4" />,
};

/** Selectable card used for radio and checkbox choices. Keeps native input semantics. */
function ChoiceCard({
  type,
  name,
  checked,
  onChange,
  title,
  desc,
  meta,
  icon,
  disabled,
}: {
  type: 'radio' | 'checkbox';
  name: string;
  checked: boolean;
  onChange: () => void;
  title: ReactNode;
  desc?: ReactNode;
  meta?: ReactNode;
  icon?: ReactNode;
  disabled?: boolean;
}) {
  return (
    <label
      className={cn(
        'group relative flex cursor-pointer items-start gap-3 rounded-md border bg-surface-1 p-3 transition-colors duration-fast',
        checked ? 'border-crimson-bright/70 bg-crimson-bright/[0.06]' : 'border-line hover:border-line-strong',
        disabled && 'cursor-not-allowed opacity-50',
        'has-[:focus-visible]:outline has-[:focus-visible]:outline-2 has-[:focus-visible]:outline-offset-2 has-[:focus-visible]:outline-crimson-fg'
      )}
    >
      <input type={type} name={name} checked={checked} onChange={onChange} disabled={disabled} className="sr-only" />
      <span
        aria-hidden
        className={cn(
          'mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center border',
          type === 'radio' ? 'rounded-full' : 'rounded-sm',
          checked ? 'border-crimson-bright bg-crimson' : 'border-line-strong'
        )}
      >
        {checked && <span className={cn('h-1.5 w-1.5 bg-fg-on-accent', type === 'radio' ? 'rounded-full' : '')} />}
      </span>
      <span className="min-w-0 flex-1">
        <span className="flex items-center gap-2 text-sm text-fg">
          {icon && <span className="text-fg-subtle">{icon}</span>}
          <span className="truncate">{title}</span>
        </span>
        {desc && <span className="mt-0.5 block text-xs text-fg-subtle">{desc}</span>}
      </span>
      {meta && <span className="shrink-0">{meta}</span>}
    </label>
  );
}

function SectionLabel({ children }: { children: ReactNode }) {
  return <h3 className="label-mono mb-2">{children}</h3>;
}

export function NewScanPage() {
  const navigate = useNavigate();
  const { toast } = useToast();
  const [params] = useSearchParams();
  const base = useAsync(() => Promise.all([api.getProjects(), api.getTools()]), []);
  const projects: Project[] = base.data?.[0] ?? [];
  const tools: ToolStatus[] = base.data?.[1] ?? [];

  const [step, setStep] = useState(0);
  const [projectId, setProjectId] = useState<number | null>(null);
  const [targetId, setTargetId] = useState<number | null>(null);
  const [categories, setCategories] = useState<string[]>(['sast', 'dependency', 'secrets']);
  const [selectedTools, setSelectedTools] = useState<string[]>([]);
  const [intensity, setIntensity] = useState<Intensity>('standard');
  const [runAi, setRunAi] = useState(true);
  const [authorized, setAuthorized] = useState(false);
  const [plan, setPlan] = useState<ScanPlan | null>(null);
  const [planError, setPlanError] = useState<string | null>(null);
  const [planLoading, setPlanLoading] = useState(false);
  const [submitting, setSubmitting] = useState(false);

  // Preselect from ?project_id= or the first project.
  useEffect(() => {
    if (projectId !== null || projects.length === 0) return;
    const wanted = Number(params.get('project_id'));
    const p = projects.find((x) => x.id === wanted) ?? projects[0];
    setProjectId(p.id);
    setTargetId(p.targets[0]?.id ?? null);
  }, [projects, projectId, params]);

  const project = projects.find((p) => p.id === projectId) ?? null;
  const target = project?.targets.find((t) => t.id === targetId) ?? null;

  const body = useMemo(
    () => ({
      project_id: projectId ?? 0,
      target_id: targetId,
      categories,
      tools: selectedTools,
      intensity,
      active_scan_approved: authorized,
      run_ai_analysis: runAi,
    }),
    [projectId, targetId, categories, selectedTools, intensity, authorized, runAi]
  );

  // Plan preview: refreshed whenever the configuration changes and the user is on/after the plan step.
  useEffect(() => {
    if (step < 2 || projectId === null || categories.length === 0) return;
    let alive = true;
    setPlanLoading(true);
    api
      .previewScanPlan(body)
      .then((raw) => {
        if (!alive) return;
        setPlan(readScanPlan(raw));
        setPlanError(null);
      })
      .catch((e) => alive && setPlanError(errorMessage(e)))
      .finally(() => alive && setPlanLoading(false));
    return () => {
      alive = false;
    };
  }, [body, step, projectId, categories.length]);

  /** Active tools that will actually run (installed). Uninstalled ones are skipped by the backend. */
  const activeTools = (plan?.steps ?? []).filter((s) => s.requiresActiveApproval && s.available).map((s) => s.toolName);

  const toggle = (list: string[], v: string) => (list.includes(v) ? list.filter((x) => x !== v) : [...list, v]);

  const canNext = [
    projectId !== null && (target === null || target.authorized),
    categories.length > 0,
    plan !== null && plan.steps.some((s) => s.available) && !planLoading,
    authorized,
  ];

  const wizardSteps: StepItem[] = WIZARD.map((label, i) => ({
    id: label,
    label: `${String(i + 1).padStart(2, '0')} ${label}`,
    status: i < step ? 'done' : i === step ? 'active' : 'pending',
  }));

  const start = async () => {
    if (projectId === null || !authorized) return;
    setSubmitting(true);
    try {
      const scan = await api.startScan(body);
      toast({ tone: 'success', title: `${scanCode(scan.id)} started`, message: `${plan?.steps.length ?? 0} tools queued.` });
      navigate(`/scans/${scan.id}`);
    } catch (e) {
      toast({ tone: 'error', title: 'Scan not started', message: errorMessage(e) });
      setSubmitting(false);
    }
  };

  const header = (
    <PageHeader
      eyebrow="operations // scans // new"
      title="New scan"
      description="Choose a target, pick checks, review the exact plan, then authorise. Nothing runs before step 4."
    />
  );

  if (base.loading) {
    return (
      <>
        {header}
        <Skeleton label="loading projects and tools" lines={4} />
      </>
    );
  }
  if (!base.data) {
    return (
      <>
        {header}
        <ErrorState message={`${base.error ?? 'No data'}. Is the backend running?`} onRetry={() => void base.reload()} />
      </>
    );
  }
  if (projects.length === 0) {
    return (
      <>
        {header}
        <EmptyState
          code="0 PROJECTS"
          title="Create a project first"
          description="A scan needs a project: a folder under agent_workspace/projects/ or a local URL."
          action={
            <ButtonLink to="/projects" variant="primary">
              Go to projects
            </ButtonLink>
          }
        />
      </>
    );
  }

  return (
    <div className="flex flex-col gap-6">
      {header}

      <nav aria-label="Wizard progress" className="rounded-md border border-line bg-surface-1 px-4 py-3">
        <Steps label="New scan steps" items={wizardSteps} />
      </nav>

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
        <div className="xl:col-span-8">
          {step === 0 && (
            <Panel eyebrow="step 01" title="Select target">
              <fieldset className="mb-5">
                <legend className="label-mono mb-2">Project</legend>
                <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
                  {projects.map((p) => (
                    <ChoiceCard
                      key={p.id}
                      type="radio"
                      name="project"
                      checked={p.id === projectId}
                      onChange={() => {
                        setProjectId(p.id);
                        setTargetId(p.targets[0]?.id ?? null);
                      }}
                      icon={<FolderGit2 aria-hidden className="h-4 w-4" />}
                      title={p.name}
                      desc={<span className="font-mono">{p.source_path ?? 'no source folder'}</span>}
                      meta={<span className="font-mono text-2xs text-fg-subtle">{p.targets.length} targets</span>}
                    />
                  ))}
                </div>
              </fieldset>
              <fieldset>
                <legend className="label-mono mb-2">Target</legend>
                <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
                  <ChoiceCard
                    type="radio"
                    name="target"
                    checked={targetId === null}
                    onChange={() => setTargetId(null)}
                    icon={<FolderGit2 aria-hidden className="h-4 w-4" />}
                    title="Project default"
                    desc={<span className="font-mono">{project?.source_path ?? '127.0.0.1'}</span>}
                    meta={<Badge tone="emerald">workspace</Badge>}
                  />
                  {(project?.targets ?? []).map((t) => (
                    <ChoiceCard
                      key={t.id}
                      type="radio"
                      name="target"
                      checked={t.id === targetId}
                      onChange={() => setTargetId(t.id)}
                      icon={TARGET_ICON[t.target_type]}
                      title={t.name}
                      desc={<span className="font-mono">{t.value}</span>}
                      meta={t.authorized ? <Badge tone="emerald">allowlisted</Badge> : <Badge tone="crimson">blocked</Badge>}
                    />
                  ))}
                </div>
                {target && !target.authorized && (
                  <Callout tone="risk" title="Target blocked by policy" className="mt-3">
                    Only localhost, 127.0.0.1, ::1 and workspace folders are allowed. Pick another target.
                  </Callout>
                )}
              </fieldset>
            </Panel>
          )}

          {step === 1 && (
            <Panel eyebrow="step 02" title="Checks and tools" bodyClassName="flex flex-col gap-6">
              <fieldset>
                <legend className="label-mono mb-2">Categories · at least one</legend>
                <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
                  {CATEGORIES.map((c) => (
                    <ChoiceCard key={c.id} type="checkbox" name="category" checked={categories.includes(c.id)} onChange={() => setCategories((l) => toggle(l, c.id))} title={c.label} desc={c.desc} />
                  ))}
                </div>
              </fieldset>
              <fieldset>
                <legend className="label-mono mb-2">Tools · optional, the planner picks when empty</legend>
                <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
                  {tools.map((t) => (
                    <ChoiceCard
                      key={t.name}
                      type="checkbox"
                      name="tool"
                      checked={selectedTools.includes(t.name)}
                      onChange={() => setSelectedTools((l) => toggle(l, t.name))}
                      title={<span className="font-mono">{t.name}</span>}
                      desc={`${t.category}${t.version ? ` · ${t.version}` : ''}`}
                      meta={
                        <span className="flex items-center gap-1.5 font-mono text-2xs text-fg-subtle">
                          <StatusDot tone={t.installed ? 'ok' : 'idle'} />
                          {t.installed ? 'ready' : 'missing'}
                        </span>
                      }
                    />
                  ))}
                </div>
              </fieldset>
              <fieldset>
                <legend className="label-mono mb-2">Intensity</legend>
                <div className="grid grid-cols-1 gap-2 md:grid-cols-3">
                  {INTENSITIES.map((i) => (
                    <ChoiceCard key={i.id} type="radio" name="intensity" checked={intensity === i.id} onChange={() => setIntensity(i.id)} title={i.label} desc={i.desc} />
                  ))}
                </div>
              </fieldset>
              <Checkbox label="Run local AI triage on top findings afterwards (uses local GPU/VRAM)" checked={runAi} onChange={(e) => setRunAi(e.target.checked)} />
            </Panel>
          )}

          {step === 2 && (
            <Panel eyebrow="step 03 · read-only" title="Plan preview" bodyClassName="flex flex-col gap-4">
              {planLoading && !plan ? (
                <Skeleton label="building plan" />
              ) : planError ? (
                <ErrorState message={planError} />
              ) : plan ? (
                <>
                  <div className="overflow-x-auto rounded-md border border-line bg-canvas p-3 font-mono text-xs leading-[1.8]" aria-label="Planned tool invocations" role="region" tabIndex={0}>
                    <div className="text-fg-subtle"># {plan.steps.length} planned · intensity={plan.intensity || intensity} · ai_triage={runAi ? 'on' : 'off'}</div>
                    {plan.steps.map((s, i) => (
                      <div key={s.toolName} className={cn('whitespace-pre', !s.available && 'text-fg-subtle line-through')}>
                        <span className="text-fg-subtle">{String(i + 1).padStart(2, '0')} </span>
                        <span className="text-crimson-fg">$ </span>
                        <span className="text-fg">{s.toolName}</span>
                        <span className="text-fg-muted"> --target </span>
                        <span className="text-emerald-fg">{s.target || '(default)'}</span>
                        <span className="text-fg-subtle">
                          {'  '}# {s.category}
                          {s.requiresActiveApproval ? ' · ACTIVE' : ''}
                          {!s.available ? ' · not installed, skipped' : ''}
                        </span>
                      </div>
                    ))}
                  </div>
                  <p className="font-mono text-2xs text-fg-subtle">Shows each tool and the target it receives. Exact flags are set by the validated tool wrappers on the backend.</p>
                  {activeTools.length > 0 && (
                    <Callout tone="risk" title="Active probing in this plan">
                      At least one tool sends traffic to the target (marked ACTIVE). Step 4 asks you to confirm you are authorised.
                    </Callout>
                  )}
                  {plan.notes.length > 0 && (
                    <ul className="flex flex-col gap-1 font-mono text-2xs text-fg-muted">
                      {plan.notes.map((n) => (
                        <li key={n}>! {n}</li>
                      ))}
                    </ul>
                  )}
                  {!plan.steps.some((s) => s.available) && (
                    <Callout tone="risk" title="Nothing can run">
                      None of the planned tools are installed. Go back and pick other categories or install a tool.
                    </Callout>
                  )}
                  {(plan.languages.length > 0 || plan.frameworks.length > 0) && (
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="label-mono mr-1">detected</span>
                      {[...plan.languages, ...plan.frameworks].map((x) => (
                        <Badge key={x} tone="outline" className="normal-case tracking-normal">
                          {x}
                        </Badge>
                      ))}
                    </div>
                  )}
                </>
              ) : null}
            </Panel>
          )}

          {step === 3 && (
            <Panel eyebrow="step 04" title="Authorise and start" bodyClassName="flex flex-col gap-4">
              <dl className="grid grid-cols-2 gap-4 sm:grid-cols-4">
                {[
                  ['project', project?.name ?? '—'],
                  ['target', target ? target.value : project?.source_path ?? '127.0.0.1'],
                  ['tools', String(plan?.steps.filter((s) => s.available).length ?? 0)],
                  ['intensity', intensity],
                ].map(([k, v]) => (
                  <div key={k} className="flex min-w-0 flex-col gap-1">
                    <dt className="label-mono">{k}</dt>
                    <dd className="truncate font-mono text-xs text-fg">{v}</dd>
                  </div>
                ))}
              </dl>
              {activeTools.length > 0 && (
                <Callout tone="risk" title="Includes active probing">
                  {activeTools.join(', ')} will send requests to the target.
                </Callout>
              )}
              <div className={cn('rounded-md border p-3', authorized ? 'border-emerald-bright/60' : 'border-dashed border-line-strong')}>
                <Checkbox
                  checked={authorized}
                  onChange={(e) => setAuthorized(e.target.checked)}
                  label="I am authorised to test this target, and I approve running every tool in the plan above, including active checks."
                />
              </div>
              <p className="font-mono text-2xs text-fg-subtle">Required. The approval is stored with the scan and written to the audit log.</p>
            </Panel>
          )}

          <div className="mt-4 flex items-center justify-between gap-2">
            <Button variant="ghost" leadingIcon={<ArrowLeft />} disabled={step === 0 || submitting} onClick={() => setStep((s) => s - 1)}>
              Back
            </Button>
            {step < 3 ? (
              <Button variant="secondary" trailingIcon={<ArrowRight />} disabled={!canNext[step]} onClick={() => setStep((s) => s + 1)}>
                Next: {WIZARD[step + 1]}
              </Button>
            ) : (
              <Button variant="primary" size="lg" leadingIcon={<Play />} disabled={!authorized} loading={submitting} onClick={start}>
                Start scan
              </Button>
            )}
          </div>
        </div>

        <aside className="xl:col-span-4" aria-label="Scan summary">
          <Panel eyebrow="summary" title="Configuration" className="xl:sticky xl:top-20">
            <dl className="flex flex-col gap-3 text-sm">
              <div>
                <dt className="label-mono">project</dt>
                <dd className="mt-0.5 text-fg">{project?.name ?? '—'}</dd>
              </div>
              <div>
                <dt className="label-mono">target</dt>
                <dd className="mt-0.5 truncate font-mono text-xs text-fg">{target ? `${target.name} · ${target.value}` : 'project default'}</dd>
              </div>
              <div>
                <dt className="label-mono">categories</dt>
                <dd className="mt-1 flex flex-wrap gap-1">
                  {categories.length ? categories.map((c) => <Badge key={c}>{c}</Badge>) : <span className="font-mono text-xs text-crimson-fg">! none selected</span>}
                </dd>
              </div>
              <div>
                <dt className="label-mono">tools</dt>
                <dd className="mt-0.5 font-mono text-xs text-fg-muted">{selectedTools.length ? selectedTools.join(', ') : 'auto (planner)'}</dd>
              </div>
              <div className="flex gap-6">
                <div>
                  <dt className="label-mono">intensity</dt>
                  <dd className="mt-0.5 font-mono text-xs text-fg">{intensity}</dd>
                </div>
                <div>
                  <dt className="label-mono">ai triage</dt>
                  <dd className="mt-0.5 font-mono text-xs text-fg">{runAi ? 'on' : 'off'}</dd>
                </div>
              </div>
            </dl>
            {step < 2 && <p className="mt-4 border-t border-dashed border-line pt-3 font-mono text-2xs text-fg-subtle">The plan is built from these choices in step 3.</p>}
          </Panel>
        </aside>
      </div>
    </div>
  );
}
