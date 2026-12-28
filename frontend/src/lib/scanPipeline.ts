import type { StepItem } from '../components/ui/Steps';
import type { Scan, ScanTask } from '../types';
import { formatDuration } from './format';

const DONE_TASK = new Set(['completed', 'skipped', 'failed', 'partial', 'requires_elevation', 'error', 'cancelled']);
const FINISHED_SCAN = new Set(['completed', 'failed', 'cancelled', 'canceled', 'partial']);

export function isScanFinished(scan: Pick<Scan, 'status'>): boolean {
  return FINISHED_SCAN.has(scan.status);
}

export function taskProgress(tasks: ScanTask[]): { done: number; failed: number; total: number; pct: number } {
  const total = tasks.length;
  const failed = tasks.filter((t) => t.status === 'failed' || t.status === 'error').length;
  const done = tasks.filter((t) => DONE_TASK.has(t.status)).length - failed;
  return { done, failed, total, pct: total ? ((done + failed) / total) * 100 : 0 };
}

/**
 * Maps the orchestrator's stages (initializing → executing_tools / running_<tool> →
 * ai_analysis → completed|failed) onto the four pipeline steps shown in the UI.
 */
export function pipelineSteps(scan: Scan): StepItem[] {
  const stage = scan.current_stage || '';
  const finished = isScanFinished(scan);
  const failed = scan.status === 'failed';
  const inTools = stage === 'executing_tools' || stage.startsWith('running_');
  const inAi = stage === 'ai_analysis';
  const p = taskProgress(scan.tasks);
  const toolTime = scan.tasks.reduce((s, t) => s + (t.duration_seconds ?? 0), 0);

  const planner: StepItem = {
    id: 'planner',
    label: 'Planner',
    status: stage === 'initializing' && !finished ? 'active' : 'done',
    detail: `${p.total} tool ${p.total === 1 ? 'task' : 'tasks'} planned`,
  };

  const toolsStatus: StepItem['status'] = inTools ? 'active' : inAi || (finished && !failed) ? 'done' : failed && p.total > p.done ? 'error' : finished ? 'done' : 'pending';
  const tools: StepItem = {
    id: 'tools',
    label: 'Tools',
    status: toolsStatus,
    meta: `${p.done + p.failed}/${p.total}${toolTime ? ` · ${formatDuration(toolTime)}` : ''}`,
    detail: inTools ? `running ${scan.active_tool ?? stage.replace('running_', '')}` : p.failed ? `${p.failed} failed` : undefined,
  };

  const normalize: StepItem = {
    id: 'normalize',
    label: 'Normalize',
    // Normalisation runs per tool inside the tools stage; it only counts as done once tools finish.
    status: inAi || (finished && !failed) ? 'done' : failed ? 'skipped' : 'pending',
    detail: `${scan.findings_count} unique findings`,
  };

  const ai: StepItem = {
    id: 'ai',
    label: 'AI triage',
    status: inAi ? 'active' : finished && !failed ? 'done' : failed ? 'skipped' : 'pending',
    detail: inAi ? 'local model triage (hypothesis)' : undefined,
  };

  return [planner, tools, normalize, ai];
}
