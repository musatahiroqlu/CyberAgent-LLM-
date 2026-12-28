import { Fragment, useMemo, useState } from 'react';
import { cn } from '../../lib/cn';

export type DiffLineType = 'add' | 'del' | 'ctx' | 'hunk' | 'meta';

export interface DiffLine {
  type: DiffLineType;
  text: string;
  oldNo: number | null;
  newNo: number | null;
}

export interface DiffHunk {
  header: string;
  lines: DiffLine[];
}

/** Parses a unified diff into hunks. Header lines (---/+++/diff) are kept as meta. */
export function parseUnifiedDiff(diff: string): { meta: string[]; hunks: DiffHunk[] } {
  const meta: string[] = [];
  const hunks: DiffHunk[] = [];
  let cur: DiffHunk | null = null;
  let oldNo = 0;
  let newNo = 0;

  for (const raw of diff.replace(/\r\n/g, '\n').split('\n')) {
    const m = /^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@(.*)$/.exec(raw);
    if (m) {
      oldNo = Number(m[1]);
      newNo = Number(m[2]);
      cur = { header: raw, lines: [] };
      hunks.push(cur);
      continue;
    }
    if (!cur) {
      if (raw.trim()) meta.push(raw);
      continue;
    }
    if (raw.startsWith('+')) cur.lines.push({ type: 'add', text: raw.slice(1), oldNo: null, newNo: newNo++ });
    else if (raw.startsWith('-')) cur.lines.push({ type: 'del', text: raw.slice(1), oldNo: oldNo++, newNo: null });
    else if (raw.startsWith('\\')) cur.lines.push({ type: 'meta', text: raw, oldNo: null, newNo: null });
    else if (raw === '' ) continue;
    else cur.lines.push({ type: 'ctx', text: raw.startsWith(' ') ? raw.slice(1) : raw, oldNo: oldNo++, newNo: newNo++ });
  }
  return { meta, hunks };
}

type Row = { left: DiffLine | null; right: DiffLine | null };

/** Pairs deletions with additions for the side-by-side view. */
function toSplitRows(lines: DiffLine[]): Row[] {
  const rows: Row[] = [];
  let i = 0;
  while (i < lines.length) {
    const l = lines[i];
    if (l.type === 'ctx' || l.type === 'meta') {
      rows.push({ left: l, right: l });
      i++;
      continue;
    }
    const dels: DiffLine[] = [];
    const adds: DiffLine[] = [];
    while (i < lines.length && lines[i].type === 'del') dels.push(lines[i++]);
    while (i < lines.length && lines[i].type === 'add') adds.push(lines[i++]);
    const n = Math.max(dels.length, adds.length);
    for (let k = 0; k < n; k++) rows.push({ left: dels[k] ?? null, right: adds[k] ?? null });
  }
  return rows;
}

const BG: Record<DiffLineType, string> = {
  add: 'bg-emerald-bright/[0.09]',
  del: 'bg-crimson-bright/[0.09]',
  ctx: '',
  hunk: 'bg-surface-1',
  meta: '',
};
const SIGN: Record<DiffLineType, string> = { add: '+', del: '-', ctx: ' ', hunk: '', meta: '' };
const SIGN_CLASS: Record<DiffLineType, string> = {
  add: 'text-emerald-fg',
  del: 'text-crimson-fg',
  ctx: 'text-fg-subtle',
  hunk: '',
  meta: 'text-fg-subtle',
};

function Num({ n }: { n: number | null }) {
  return <td className="w-12 select-none border-r border-line px-2 text-right align-top tabular text-fg-subtle/70">{n ?? ''}</td>;
}

function Code({ line }: { line: DiffLine | null }) {
  if (!line) return <td className="bg-surface-1/60" colSpan={1} />;
  return (
    <td className={cn('whitespace-pre-wrap break-all px-2 align-top text-fg', BG[line.type])}>
      <span aria-hidden className={cn('mr-2 select-none', SIGN_CLASS[line.type])}>
        {SIGN[line.type]}
      </span>
      <span className="sr-only">{line.type === 'add' ? 'added: ' : line.type === 'del' ? 'removed: ' : ''}</span>
      {line.text || ' '}
    </td>
  );
}

export type HunkDecision = 'accept' | 'reject';

export interface DiffReview {
  /** Decision per hunk index; missing = undecided. */
  decisions: Partial<Record<number, HunkDecision>>;
  onDecide: (hunk: number, decision: HunkDecision | undefined) => void;
}

/** Review summary for a diff: how many hunks exist and how many were accepted/rejected. */
export function reviewSummary(diff: string, decisions: Partial<Record<number, HunkDecision>>) {
  const total = parseUnifiedDiff(diff).hunks.length;
  const values = Array.from({ length: total }, (_, i) => decisions[i]);
  const accepted = values.filter((d) => d === 'accept').length;
  const rejected = values.filter((d) => d === 'reject').length;
  return { total, accepted, rejected, pending: total - accepted - rejected, allAccepted: total > 0 && accepted === total };
}

export interface DiffViewerProps {
  diff: string;
  filename?: string;
  defaultMode?: 'unified' | 'split';
  maxHeight?: string;
  /**
   * Review mode: every hunk gets accept / reject toggles. The backend applies a proposal
   * as a whole, so hosts typically require every hunk accepted before enabling "apply".
   */
  review?: DiffReview;
  className?: string;
}

export function DiffViewer({ diff, filename, defaultMode = 'unified', maxHeight = '480px', review, className }: DiffViewerProps) {
  const [mode, setMode] = useState<'unified' | 'split'>(defaultMode);
  const parsed = useMemo(() => parseUnifiedDiff(diff), [diff]);
  const stats = useMemo(() => {
    let add = 0;
    let del = 0;
    parsed.hunks.forEach((h) => h.lines.forEach((l) => (l.type === 'add' ? add++ : l.type === 'del' ? del++ : 0)));
    return { add, del };
  }, [parsed]);

  return (
    <figure className={cn('min-w-0 overflow-hidden rounded-md border border-line bg-canvas', className)}>
      <figcaption className="flex h-9 items-center justify-between gap-3 border-b border-line bg-surface-1 px-3">
        <div className="flex min-w-0 items-center gap-3 font-mono text-2xs">
          <span className="truncate text-fg-muted">{filename ?? parsed.meta.find((m) => m.startsWith('+++'))?.slice(4) ?? 'diff'}</span>
          <span className="tabular text-emerald-fg">+{stats.add}</span>
          <span className="tabular text-crimson-fg">-{stats.del}</span>
        </div>
        <div role="group" aria-label="Diff layout" className="inline-flex rounded-sm border border-line-strong">
          {(['unified', 'split'] as const).map((m, i) => (
            <button
              key={m}
              type="button"
              aria-pressed={mode === m}
              onClick={() => setMode(m)}
              className={cn('h-6 px-2 font-mono text-label uppercase tracking-wider', i > 0 && 'border-l border-line-strong', mode === m ? 'bg-surface-3 text-fg' : 'text-fg-subtle hover:text-fg')}
            >
              {m}
            </button>
          ))}
        </div>
      </figcaption>
      <div className="overflow-auto" style={{ maxHeight }} tabIndex={0}>
        {parsed.hunks.length === 0 ? (
          <div className="p-4 font-mono text-xs text-fg-subtle">// empty diff</div>
        ) : (
          <table className="w-full border-collapse font-mono text-xs leading-[1.6]">
            <tbody>
              {parsed.hunks.map((h, hi) => {
                const decision = review?.decisions[hi];
                const rejected = decision === 'reject';
                return (
                <Fragment key={hi}>
                  <tr className={BG.hunk}>
                    <td colSpan={mode === 'unified' ? 3 : 4} className="border-y border-line px-3 py-1 text-2xs text-fg-subtle">
                      <div className="flex items-center justify-between gap-3">
                        <span className="truncate">
                          <span className="mr-2 text-fg-muted">
                            hunk {hi + 1}/{parsed.hunks.length}
                          </span>
                          {h.header}
                        </span>
                        {review && (
                          <span role="group" aria-label={`Decision for hunk ${hi + 1}`} className="flex shrink-0 items-center gap-1">
                            {decision && (
                              <span className={cn('mr-1 uppercase tracking-wider', decision === 'accept' ? 'text-emerald-fg' : 'text-crimson-fg')}>
                                {decision === 'accept' ? 'accepted' : 'rejected'}
                              </span>
                            )}
                            <button
                              type="button"
                              aria-pressed={decision === 'accept'}
                              onClick={() => review.onDecide(hi, decision === 'accept' ? undefined : 'accept')}
                              className={cn(
                                'h-6 rounded-sm border px-2 uppercase tracking-wider transition-colors duration-fast',
                                decision === 'accept' ? 'border-emerald-bright bg-emerald-bright/15 text-emerald-fg' : 'border-line-strong text-fg-subtle hover:border-emerald-bright/70 hover:text-emerald-fg'
                              )}
                            >
                              accept
                            </button>
                            <button
                              type="button"
                              aria-pressed={rejected}
                              onClick={() => review.onDecide(hi, rejected ? undefined : 'reject')}
                              className={cn(
                                'h-6 rounded-sm border px-2 uppercase tracking-wider transition-colors duration-fast',
                                rejected ? 'border-crimson-bright bg-crimson-bright/15 text-crimson-fg' : 'border-line-strong text-fg-subtle hover:border-crimson-bright/70 hover:text-crimson-fg'
                              )}
                            >
                              reject
                            </button>
                          </span>
                        )}
                      </div>
                    </td>
                  </tr>
                  {mode === 'unified'
                    ? h.lines.map((l, li) => (
                        <tr key={li} className={cn(rejected && 'opacity-40')}>
                          <Num n={l.oldNo} />
                          <Num n={l.newNo} />
                          <Code line={l} />
                        </tr>
                      ))
                    : toSplitRows(h.lines).map((r, ri) => (
                        <tr key={ri} className={cn(rejected && 'opacity-40')}>
                          <Num n={r.left?.oldNo ?? null} />
                          <Code line={r.left} />
                          <Num n={r.right?.newNo ?? null} />
                          <Code line={r.right} />
                        </tr>
                      ))}
                </Fragment>
                );
              })}
            </tbody>
          </table>
        )}
      </div>
    </figure>
  );
}
