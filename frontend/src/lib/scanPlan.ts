/** Typed reader for POST /scans/plan (the backend returns free-form JSON). */

export interface PlanStep {
  toolName: string;
  displayName: string;
  category: string;
  target: string;
  available: boolean;
  requiresActiveApproval: boolean;
  status: string;
}

export interface ScanPlan {
  intensity: string;
  steps: PlanStep[];
  notes: string[];
  requiresActiveApproval: boolean;
  languages: string[];
  frameworks: string[];
}

type Json = Record<string, unknown>;
const isObj = (v: unknown): v is Json => typeof v === 'object' && v !== null && !Array.isArray(v);
const s = (v: unknown, fallback = ''): string => (typeof v === 'string' ? v : fallback);

export function readScanPlan(raw: unknown): ScanPlan {
  const o = isObj(raw) ? raw : {};
  const steps = Array.isArray(o.steps) ? o.steps.filter(isObj) : [];
  const stack = isObj(o.tech_stack) ? o.tech_stack : {};
  const langs = Array.isArray(stack.languages) ? stack.languages : [];
  return {
    intensity: s(o.intensity),
    steps: steps.map((st) => ({
      toolName: s(st.tool_name),
      displayName: s(st.display_name, s(st.tool_name)),
      category: s(st.category),
      target: s(st.target),
      available: st.available === true,
      requiresActiveApproval: st.requires_active_approval === true,
      status: s(st.status),
    })),
    notes: Array.isArray(o.notes) ? o.notes.filter((n): n is string => typeof n === 'string') : [],
    requiresActiveApproval: o.requires_active_approval === true,
    languages: langs.map((l) => (isObj(l) ? s(l.name) : s(l))).filter(Boolean),
    frameworks: Array.isArray(stack.frameworks) ? stack.frameworks.filter((f): f is string => typeof f === 'string') : [],
  };
}
