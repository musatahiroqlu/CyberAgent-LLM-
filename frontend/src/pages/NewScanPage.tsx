import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Play, ShieldCheck, AlertTriangle } from 'lucide-react';
import { api } from '../services/api';
import type { Project, ToolStatus } from '../types';
import { PageHeader, StatusBadge } from '../components/ui/Badges';

const SCAN_CATEGORIES = [
  { id: 'sast', label: 'Static Application Security Testing (SAST)' },
  { id: 'dependency', label: 'Dependency Vulnerability Analysis' },
  { id: 'secrets', label: 'Secret Detection' },
  { id: 'config', label: 'Configuration Security Analysis' },
  { id: 'web', label: 'Web Application Security Testing' },
  { id: 'network', label: 'Network Security Assessment' },
  { id: 'full', label: 'Full Security Assessment' },
];

export function NewScanPage() {
  const navigate = useNavigate();
  const [projects, setProjects] = useState<Project[]>([]);
  const [tools, setTools] = useState<ToolStatus[]>([]);
  const [projectId, setProjectId] = useState<number | ''>('');
  const [targetId, setTargetId] = useState<number | ''>('');
  const [categories, setCategories] = useState<string[]>(['sast', 'dependency', 'secrets']);
  const [selectedTools, setSelectedTools] = useState<string[]>([]);
  const [intensity, setIntensity] = useState<'passive' | 'standard' | 'deep'>('standard');
  const [runAiAnalysis, setRunAiAnalysis] = useState(true);
  const [approved, setApproved] = useState(false);
  const [plan, setPlan] = useState<Record<string, any> | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    Promise.all([api.getProjects(), api.getTools()]).then(([p, t]) => {
      setProjects(p);
      setTools(t);
      if (p.length > 0) {
        setProjectId(p[0].id);
        if (p[0].targets.length > 0) setTargetId(p[0].targets[0].id);
      }
    });
  }, []);

  const currentProject = projects.find((p) => p.id === projectId);

  const toggleCategory = (id: string) => {
    setCategories((prev) =>
      prev.includes(id) ? prev.filter((c) => c !== id) : [...prev, id]
    );
  };

  const toggleTool = (name: string) => {
    setSelectedTools((prev) =>
      prev.includes(name) ? prev.filter((t) => t !== name) : [...prev, name]
    );
  };

  useEffect(() => {
    if (!projectId || categories.length === 0) {
      setPlan(null);
      return;
    }
    api
      .previewScanPlan({
        project_id: Number(projectId),
        target_id: targetId ? Number(targetId) : null,
        categories,
        tools: selectedTools,
        intensity,
        active_scan_approved: approved,
        run_ai_analysis: runAiAnalysis,
      })
      .then(setPlan)
      .catch(() => setPlan(null));
  }, [projectId, targetId, categories, selectedTools, intensity, approved, runAiAnalysis]);

  const handleStart = async () => {
    if (!projectId) return;
    setError(null);
    setSubmitting(true);
    try {
      const scan = await api.startScan({
        project_id: Number(projectId),
        target_id: targetId ? Number(targetId) : null,
        categories,
        tools: selectedTools,
        intensity,
        active_scan_approved: approved,
        run_ai_analysis: runAiAnalysis,
      });
      navigate(`/scans/${scan.id}`);
    } catch (err: any) {
      setError(err.message);
    } finally {
      setSubmitting(false);
    }
  };

  const requiresActiveApproval = Boolean(plan?.requires_active_approval);

  return (
    <div>
      <PageHeader
        title="Configure New Security Scan"
        subtitle="Select project scope, security categories, tools, and explicitly approve active scanning before launch."
      />

      {error && (
        <div className="mb-4 rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-400">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <div className="space-y-5 lg:col-span-8">
          <div className="cyber-card p-5">
            <h2 className="mb-3 text-sm font-semibold text-foreground">1. Project & Target</h2>
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-xs text-muted">Project</label>
                <select
                  className="cyber-input"
                  value={projectId}
                  onChange={(e) => {
                    const pid = Number(e.target.value);
                    setProjectId(pid);
                    const found = projects.find((p) => p.id === pid);
                    setTargetId(found?.targets[0]?.id ?? '');
                  }}
                >
                  {projects.length === 0 && <option value="">Create a project first</option>}
                  {projects.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="mb-1 block text-xs text-muted">Target</label>
                <select
                  className="cyber-input"
                  value={targetId}
                  onChange={(e) => setTargetId(e.target.value ? Number(e.target.value) : '')}
                >
                  <option value="">Project default</option>
                  {(currentProject?.targets || []).map((t) => (
                    <option key={t.id} value={t.id}>
                      {t.name} — {t.value}
                    </option>
                  ))}
                </select>
              </div>
            </div>
          </div>

          <div className="cyber-card p-5">
            <h2 className="mb-3 text-sm font-semibold text-foreground">2. Scan Categories</h2>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              {SCAN_CATEGORIES.map((c) => (
                <label
                  key={c.id}
                  className={`flex cursor-pointer items-center gap-2.5 rounded-lg border px-3 py-2.5 text-xs transition ${
                    categories.includes(c.id)
                      ? 'border-accent bg-accent/15 text-foreground'
                      : 'border-line bg-elevated/30 text-muted hover:border-line'
                  }`}
                >
                  <input
                    type="checkbox"
                    checked={categories.includes(c.id)}
                    onChange={() => toggleCategory(c.id)}
                    className="accent-violet-600"
                  />
                  {c.label}
                </label>
              ))}
            </div>
          </div>

          <div className="cyber-card p-5">
            <div className="mb-3 flex items-center justify-between">
              <h2 className="text-sm font-semibold text-foreground">3. Explicit Tool Selection (Optional)</h2>
              <span className="text-[11px] text-muted">Leave empty to let planner choose automatically</span>
            </div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              {tools.map((t) => (
                <label
                  key={t.name}
                  className={`flex cursor-pointer items-center justify-between rounded-lg border px-3 py-2 text-xs ${
                    selectedTools.includes(t.name)
                      ? 'border-accent bg-accent/15'
                      : 'border-line bg-elevated/30'
                  }`}
                >
                  <div className="flex items-center gap-2">
                    <input
                      type="checkbox"
                      checked={selectedTools.includes(t.name)}
                      onChange={() => toggleTool(t.name)}
                      className="accent-violet-600"
                    />
                    <span className="font-medium text-foreground">{t.display_name}</span>
                  </div>
                  <StatusBadge status={t.status} />
                </label>
              ))}
            </div>
          </div>

          <div className="cyber-card p-5">
            <h2 className="mb-3 text-sm font-semibold text-foreground">4. Intensity & AI Triage</h2>
            <div className="flex flex-wrap gap-3">
              {(['passive', 'standard', 'deep'] as const).map((lvl) => (
                <button
                  key={lvl}
                  type="button"
                  onClick={() => setIntensity(lvl)}
                  className={`rounded-lg border px-4 py-2 text-xs font-medium capitalize transition ${
                    intensity === lvl
                      ? 'border-accent bg-accent/20 text-violet-300'
                      : 'border-line bg-elevated/40 text-muted'
                  }`}
                >
                  {lvl}
                </button>
              ))}
            </div>
            <label className="mt-4 flex items-center gap-2 text-xs text-muted">
              <input
                type="checkbox"
                checked={runAiAnalysis}
                onChange={(e) => setRunAiAnalysis(e.target.checked)}
                className="accent-violet-600"
              />
              Run local Ollama AI triage on top findings after scanning (uses local GPU/VRAM)
            </label>
          </div>
        </div>

        {/* Review & Approval Sidebar */}
        <div className="lg:col-span-4">
          <div className="cyber-card sticky top-20 p-5">
            <div className="mb-3 flex items-center gap-2 text-sm font-semibold text-foreground">
              <ShieldCheck className="h-4 w-4 text-emerald-400" />
              Scan Plan Review & Approval
            </div>
            <div className="space-y-2 text-xs">
              <div className="flex justify-between">
                <span className="text-muted">Project</span>
                <span className="font-medium text-foreground">{currentProject?.name || '—'}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-muted">Intensity</span>
                <span className="capitalize text-foreground">{intensity}</span>
              </div>
              <div className="border-t border-line pt-2">
                <div className="mb-1.5 text-muted">Planned Tools:</div>
                {(plan?.steps || []).length === 0 ? (
                  <p className="text-muted">Select categories/tools to preview plan.</p>
                ) : (
                  <div className="space-y-1.5">
                    {plan?.steps.map((s: any) => (
                      <div
                        key={s.tool_name}
                        className="flex items-center justify-between rounded bg-elevated/60 px-2.5 py-1.5"
                      >
                        <span className="font-medium text-foreground">{s.display_name}</span>
                        <span className={s.available ? 'text-emerald-400' : 'text-yellow-400'}>
                          {s.available ? 'ready' : 'missing'}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>

            {requiresActiveApproval && (
              <div className="mt-4 rounded-lg border border-yellow-500/30 bg-yellow-500/10 p-3 text-xs text-yellow-300">
                <div className="flex items-center gap-1.5 font-semibold">
                  <AlertTriangle className="h-4 w-4" />
                  Active Scanning Approval Required
                </div>
                <p className="mt-1 opacity-90">
                  Selected tools include active probing (Nmap or OWASP ZAP active mode). Confirm this target is authorized.
                </p>
              </div>
            )}

            <label className="mt-4 flex cursor-pointer items-start gap-2 rounded-lg border border-line bg-elevated/40 p-3 text-xs text-foreground">
              <input
                type="checkbox"
                checked={approved}
                onChange={(e) => setApproved(e.target.checked)}
                className="mt-0.5 accent-violet-600"
              />
              <span>
                I authorize CyberAgent to run the listed tools against this local target and understand active checks require explicit approval.
              </span>
            </label>

            <button
              onClick={handleStart}
              disabled={
                submitting ||
                !projectId ||
                categories.length === 0 ||
                (requiresActiveApproval && !approved)
              }
              className="cyber-btn-primary mt-4 w-full"
            >
              <Play className="h-4 w-4" />
              {submitting ? 'Starting Assessment...' : 'Start Security Scan'}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
