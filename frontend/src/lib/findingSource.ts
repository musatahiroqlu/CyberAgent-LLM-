import type { ExternalFindingRead, Finding } from '../types';
import { externalFindingCode, findingCode } from './format';

/**
 * Local and external findings have separate id spaces. External ones are adapted to the
 * Finding shape (fields they lack are empty) so one table and one drawer can show both;
 * anything that keys, links or writes a finding goes through these helpers.
 */

export const isExternal = (f: Pick<Finding, 'source'>): boolean => f.source === 'external';

/** Unique across both sources: 12 for local F-0012, "x12" for external XF-0012. */
export function findingKey(f: Pick<Finding, 'id' | 'source'>): string | number {
  return isExternal(f) ? `x${f.id}` : f.id;
}

export function codeOf(f: Pick<Finding, 'id' | 'source'>): string {
  return isExternal(f) ? externalFindingCode(f.id) : findingCode(f.id);
}

/** Findings page URL for one finding: ?id= (local) or ?xid= (external). */
export function findingHref(f: Pick<Finding, 'id' | 'source'>): string {
  return isExternal(f) ? `/findings?xid=${f.id}` : `/findings?id=${f.id}`;
}

export function fromExternal(x: ExternalFindingRead): Finding {
  return {
    id: x.id,
    source: 'external',
    target_id: x.target_id,
    target_name: x.target_name,
    target_value: x.target_value,
    project_id: 0,
    project_name: x.target_name,
    scan_id: x.scan_id,
    fingerprint: x.fingerprint,
    title: x.title,
    severity: x.severity,
    cvss_score: null,
    confidence: x.confidence,
    cwe_id: x.cwe_id,
    owasp_category: x.owasp_category,
    affected_location: x.affected_location,
    line_number: null,
    evidence: x.evidence,
    detection_tool: x.detection_tool,
    rule_id: null,
    technical_explanation: x.technical_explanation,
    potential_impact: '',
    recommended_remediation: x.recommended_remediation,
    ai_analysis: x.ai_analysis,
    is_ai_hypothesis: x.is_ai_hypothesis,
    priority_score: x.priority_score,
    status: x.status,
    verification_status: 'not_applicable',
    occurrence_count: x.occurrence_count,
    created_at: x.created_at,
    updated_at: x.updated_at,
  };
}
