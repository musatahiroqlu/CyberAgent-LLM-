import { api } from '../services/api';
import type { ExternalScanRun } from '../types';

export interface ExternalRunWithTarget extends ExternalScanRun {
  target_name: string;
}

/** Statuses of an external run that produced usable results. */
export const EXTERNAL_RUN_DONE = new Set(['completed', 'partial']);

/** An external run has finished (successfully or not) and will not change any more. */
export const isExternalRunFinished = (r: Pick<ExternalScanRun, 'status'>) => ['completed', 'partial', 'failed', 'cancelled'].includes(r.status);

/** Every external target's runs, newest first. There is no all-runs endpoint, so ask per target. */
export async function loadExternalRuns(): Promise<ExternalRunWithTarget[]> {
  const targets = await api.getExternalTargets();
  const lists = await Promise.all(
    targets.map((t) => api.getExternalScanHistory(t.id).then((runs) => runs.map((r) => ({ ...r, target_name: t.name }))))
  );
  return lists.flat().sort((a, b) => b.id - a.id);
}
