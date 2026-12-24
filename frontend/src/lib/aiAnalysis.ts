/**
 * Typed, defensive reader for Finding.ai_analysis. The backend stores this as free-form
 * JSON (two schema generations exist), so every field is optional and validated here.
 */

type Json = Record<string, unknown>;

const isObj = (v: unknown): v is Json => typeof v === 'object' && v !== null && !Array.isArray(v);
const str = (o: Json, k: string): string | undefined => (typeof o[k] === 'string' && (o[k] as string).trim() ? (o[k] as string) : undefined);
const num = (o: Json, k: string): number | undefined => (typeof o[k] === 'number' && Number.isFinite(o[k]) ? (o[k] as number) : undefined);
const strList = (o: Json, k: string): string[] => (Array.isArray(o[k]) ? (o[k] as unknown[]).filter((x): x is string => typeof x === 'string') : []);

export interface AiTriage {
  analyzed: boolean;
  model?: string;
  summary?: string;
  explanation?: string;
  rootCause?: string;
  impact?: string;
  exploitability?: string;
  aiSeverity?: string;
  priorityScore?: number;
  priorityCategory?: string;
  priorityExplanation?: string;
  confidence?: string;
  /** e.g. "Likely True Positive", "Likely False Positive", "Needs Verification". */
  verdict?: string;
  verdictConfidence?: number;
  missingEvidence?: string;
  recommendation?: string;
  steps: string[];
  verificationSteps: string[];
  error?: string;
}

export function readAiTriage(raw: unknown): AiTriage {
  if (!isObj(raw)) return { analyzed: false, steps: [], verificationSteps: [] };
  const fp = isObj(raw.false_positive_assessment) ? raw.false_positive_assessment : {};
  const rem = isObj(raw.remediation) ? raw.remediation : {};
  return {
    analyzed: raw.analyzed_by_ai === true,
    model: str(raw, 'model'),
    summary: str(raw, 'executive_summary') ?? str(raw, 'summary'),
    explanation: str(raw, 'technical_explanation'),
    rootCause: str(raw, 'root_cause'),
    impact: str(raw, 'potential_security_impact') ?? str(raw, 'impact_assessment'),
    exploitability: str(raw, 'exploitability_assessment'),
    aiSeverity: str(raw, 'ai_severity'),
    priorityScore: num(raw, 'priority_score'),
    priorityCategory: str(raw, 'priority_category'),
    priorityExplanation: str(raw, 'priority_explanation'),
    confidence: str(raw, 'confidence_level') ?? str(raw, 'confidence_note'),
    verdict: str(fp, 'status') ?? (str(raw, 'false_positive_likelihood') ? `FP likelihood: ${str(raw, 'false_positive_likelihood')}` : undefined),
    verdictConfidence: num(fp, 'confidence_score'),
    missingEvidence: str(fp, 'missing_evidence'),
    recommendation: str(rem, 'recommended_solution'),
    steps: strList(rem, 'step_by_step_guidance').length ? strList(rem, 'step_by_step_guidance') : strList(raw, 'remediation_steps'),
    verificationSteps: strList(rem, 'verification_steps'),
    error: str(raw, 'error'),
  };
}

export type TriageTone = 'risk' | 'safe' | 'neutral';

/** Short label for the table's "AI triage" column. */
export function triageLabel(raw: unknown): { label: string; tone: TriageTone } {
  const t = readAiTriage(raw);
  if (!t.analyzed) return { label: 'not analyzed', tone: 'neutral' };
  const v = (t.verdict ?? '').toLowerCase();
  if (v.includes('false')) return { label: 'likely FP', tone: 'safe' };
  if (v.includes('true')) return { label: 'likely TP', tone: 'risk' };
  return { label: 'needs verify', tone: 'neutral' };
}
