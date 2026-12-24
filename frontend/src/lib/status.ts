/**
 * Status semantics. The palette only allows two meanings:
 * crimson = risk / blocked / failed, emerald = verified / safe / live.
 * Everything else is neutral.
 */
export type StatusTone = 'live' | 'ok' | 'risk' | 'warn' | 'idle';

const TONES: Record<string, StatusTone> = {
  running: 'live',
  in_progress: 'live',
  in_remediation: 'live',
  connected: 'live',
  completed: 'ok',
  available: 'ok',
  installed: 'ok',
  fixed: 'ok',
  verified: 'ok',
  verified_fixed: 'ok',
  passed_fixed: 'ok',
  applied: 'ok',
  approved: 'ok',
  allowed: 'ok',
  authorized: 'ok',
  failed: 'risk',
  error: 'risk',
  blocked: 'risk',
  revoked: 'risk',
  confirmed: 'risk',
  still_present: 'risk',
  verified_present: 'risk',
  open: 'warn',
  partial: 'warn',
  requires_elevation: 'warn',
  rolled_back: 'warn',
  proposed: 'warn',
  cancelled: 'idle',
  canceled: 'idle',
  pending: 'idle',
  queued: 'idle',
  skipped: 'idle',
  rejected: 'idle',
  missing: 'idle',
  false_positive: 'idle',
  accepted_risk: 'idle',
};

export function statusTone(status: string | null | undefined): StatusTone {
  return TONES[(status ?? '').toLowerCase()] ?? 'idle';
}

export function humanizeStatus(status: string): string {
  return status.replace(/_/g, ' ');
}
