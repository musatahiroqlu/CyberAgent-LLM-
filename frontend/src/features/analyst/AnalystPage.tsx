import { useEffect, useMemo, useRef, useState, type FormEvent, type KeyboardEvent } from 'react';
import { useNavigate } from 'react-router-dom';
import { MessageSquarePlus, Send, Trash2 } from 'lucide-react';
import { api } from '../../services/api';
import { useAsync } from '../../lib/hooks/useAsync';
import { useLocalStorage } from '../../lib/hooks/useLocalStorage';
import { errorMessage, externalRunCode, formatLocation, relativeTime, scanCode } from '../../lib/format';
import { codeOf, findingHref } from '../../lib/findingSource';
import type { AnalystReference } from '../../types';
import { cn } from '../../lib/cn';
import { useConnection } from '../../app/providers/ConnectionProvider';
import { Button, ChatBubble, EmptyState, IconButton, PageHeader, Select, StatusPill, Textarea, type SourceChip } from '../../components/ui';

interface Message {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  at: string;
  refs?: AnalystReference[];
  evidence?: string[];
  warnings?: string[];
  model?: string;
  hypothesis?: boolean;
  error?: boolean;
}

interface Conversation {
  id: string;
  title: string;
  projectId: number | null;
  scanId: number | null;
  /** External scope; set instead of projectId/scanId. Optional so older saved chats still load. */
  targetId?: number | null;
  extRunId?: number | null;
  createdAt: string;
  messages: Message[];
}

const STORAGE_KEY = 'cyberagent-analyst-conversations';
const MAX_CONVERSATIONS = 30;

const SUGGESTIONS = [
  'Which findings should I fix first, and why?',
  'Which findings look like false positives?',
  'Summarise the latest scan for a non-technical manager.',
  'Explain the secret-detection findings and how to rotate them.',
  'What is the attack surface of this project?',
  'What does the latest external scan expose, and what should I close first?',
];

type Scope = Pick<Conversation, 'projectId' | 'scanId' | 'targetId' | 'extRunId'>;
const NO_SCOPE: Scope = { projectId: null, scanId: null, targetId: null, extRunId: null };

/** Scope select value: '' (everything), 'p:<project id>' or 't:<external target id>'. */
function scopeValue(c: Scope | null): string {
  if (c?.targetId) return `t:${c.targetId}`;
  if (c?.projectId) return `p:${c.projectId}`;
  return '';
}

const isConversations = (v: unknown): v is Conversation[] =>
  Array.isArray(v) && v.every((c) => typeof c === 'object' && c !== null && 'id' in c && Array.isArray((c as { messages?: unknown }).messages));

const uid = () => `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;

function newConversation(scope: Scope): Conversation {
  return { id: uid(), title: 'New conversation', ...scope, createdAt: new Date().toISOString(), messages: [] };
}

export function AnalystPage() {
  const navigate = useNavigate();
  const { ollama, ollamaStatus } = useConnection();
  const ctx = useAsync(
    () => Promise.all([api.getProjects(), api.getScans(), api.getExternalTargets().catch(() => [])]),
    []
  );
  const projects = ctx.data?.[0] ?? [];
  const scans = ctx.data?.[1] ?? [];
  const targets = ctx.data?.[2] ?? [];

  const [conversations, setConversations] = useLocalStorage<Conversation[]>(STORAGE_KEY, [], isConversations);
  const [activeId, setActiveId] = useState<string | null>(() => conversations[0]?.id ?? null);
  const [draft, setDraft] = useState('');
  const [pending, setPending] = useState(false);
  const scroller = useRef<HTMLDivElement>(null);
  const input = useRef<HTMLTextAreaElement>(null);

  const active = conversations.find((c) => c.id === activeId) ?? null;
  const projectId = active?.projectId ?? null;
  const scanId = active?.scanId ?? null;
  const targetId = active?.targetId ?? null;
  const extRunId = active?.extRunId ?? null;
  const scopedScans = useMemo(() => (projectId ? scans.filter((s) => s.project_id === projectId) : scans), [scans, projectId]);
  const runs = useAsync(() => (targetId ? api.getExternalScanHistory(targetId) : Promise.resolve([])), [targetId]);

  useEffect(() => {
    scroller.current?.scrollTo({ top: scroller.current.scrollHeight });
  }, [active?.messages.length, pending]);

  const update = (id: string, fn: (c: Conversation) => Conversation) => setConversations((list) => list.map((c) => (c.id === id ? fn(c) : c)));

  const ensureActive = (): Conversation => {
    if (active) return active;
    const c = newConversation(NO_SCOPE);
    setConversations((list) => [c, ...list].slice(0, MAX_CONVERSATIONS));
    setActiveId(c.id);
    return c;
  };

  const setContext = (patch: Partial<Scope>) => {
    const c = ensureActive();
    update(c.id, (x) => ({ ...x, ...patch }));
  };

  const ask = async (question: string) => {
    const q = question.trim();
    if (!q || pending) return;
    const c = ensureActive();
    const userMsg: Message = { id: uid(), role: 'user', content: q, at: new Date().toISOString() };
    update(c.id, (x) => ({ ...x, title: x.messages.length === 0 ? q.slice(0, 60) : x.title, messages: [...x.messages, userMsg] }));
    setDraft('');
    setPending(true);
    try {
      const res = await api.analystChat(
        c.targetId
          ? { question: q, external_target_id: c.targetId, external_scan_id: c.extRunId ?? undefined }
          : { question: q, project_id: c.projectId ?? undefined, scan_id: c.scanId ?? undefined }
      );
      const msg: Message = {
        id: uid(),
        role: 'assistant',
        content: res.answer,
        at: new Date().toISOString(),
        refs: res.referenced_findings,
        evidence: res.evidence_summary,
        warnings: res.warnings,
        model: res.model_used,
        hypothesis: res.is_ai_hypothesis,
      };
      update(c.id, (x) => ({ ...x, messages: [...x.messages, msg] }));
    } catch (e) {
      update(c.id, (x) => ({ ...x, messages: [...x.messages, { id: uid(), role: 'assistant', content: errorMessage(e, 'The analyst request failed.'), at: new Date().toISOString(), error: true }] }));
    } finally {
      setPending(false);
      input.current?.focus();
    }
  };

  const submit = (e: FormEvent) => {
    e.preventDefault();
    void ask(draft);
  };

  const onKey = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      void ask(draft);
    }
  };

  const startNew = () => {
    const c = newConversation({ projectId, scanId, targetId, extRunId });
    setConversations((list) => [c, ...list].slice(0, MAX_CONVERSATIONS));
    setActiveId(c.id);
    input.current?.focus();
  };

  const remove = (id: string) => {
    setConversations((list) => list.filter((c) => c.id !== id));
    if (id === activeId) setActiveId(conversations.find((c) => c.id !== id)?.id ?? null);
  };

  const sources = (m: Message): SourceChip[] =>
    (m.refs ?? []).slice(0, 8).flatMap((r) => {
      const key = `${r.source === 'external' ? 'x' : ''}${r.id}`;
      const open = () => navigate(findingHref(r));
      return [
        { id: `f-${key}`, label: codeOf(r), onClick: open },
        ...(r.affected_location ? [{ id: `l-${key}`, label: formatLocation(r.affected_location, null), onClick: open }] : []),
      ];
    });

  const onScopeChange = (value: string) => {
    const [kind, raw] = value.split(':');
    const id = Number(raw);
    if (kind === 't' && id) setContext({ ...NO_SCOPE, targetId: id });
    else if (kind === 'p' && id) setContext({ ...NO_SCOPE, projectId: id });
    else setContext(NO_SCOPE);
  };

  const modelLabel = ollamaStatus?.configured_model ?? 'local model';

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        eyebrow="analysis // analyst"
        title="AI Analyst"
        description="Questions are answered from your scan data by the local model. Answers are hypotheses until verified."
        actions={
          <>
            <StatusPill status={ollama === 'up' ? 'connected' : ollama === 'degraded' ? 'partial' : 'failed'} label={ollama === 'up' ? modelLabel : ollama === 'degraded' ? 'model missing' : 'ollama offline'} />
            <Button variant="primary" leadingIcon={<MessageSquarePlus />} onClick={startNew}>
              New chat
            </Button>
          </>
        }
      />

      <div className="grid min-h-[600px] grid-cols-1 gap-4 lg:h-[calc(100vh-230px)] lg:grid-cols-12">
        <nav aria-label="Conversations" className="flex min-h-0 flex-col rounded-md border border-line bg-surface-1 lg:col-span-3">
          <div className="label-mono border-b border-dashed border-line-strong px-3 py-2.5">conversations · {conversations.length}</div>
          {conversations.length === 0 ? (
            <p className="p-3 font-mono text-2xs text-fg-subtle">// none yet. Ask something to start one. Stored in this browser only.</p>
          ) : (
            <ul className="min-h-0 flex-1 overflow-y-auto py-1">
              {conversations.map((c) => (
                <li key={c.id} className="group relative">
                  <button
                    type="button"
                    onClick={() => setActiveId(c.id)}
                    aria-current={c.id === activeId ? 'true' : undefined}
                    className={cn('relative block w-full px-3 py-2 pr-9 text-left transition-colors duration-fast', c.id === activeId ? 'bg-surface-3' : 'hover:bg-surface-2')}
                  >
                    {c.id === activeId && <span aria-hidden className="absolute inset-y-0 left-0 w-0.5 bg-crimson-bright" />}
                    <span className="block truncate text-sm text-fg">{c.title}</span>
                    <span className="block truncate font-mono text-2xs text-fg-subtle">
                      {c.messages.length} msg · {relativeTime(c.createdAt)}
                      {c.scanId ? ` · ${scanCode(c.scanId)}` : ''}
                      {c.extRunId ? ` · ${externalRunCode(c.extRunId)}` : c.targetId ? ' · external' : ''}
                    </span>
                  </button>
                  <IconButton
                    label={`Delete conversation ${c.title}`}
                    icon={<Trash2 />}
                    size="sm"
                    className="absolute right-1 top-1/2 h-6 w-6 -translate-y-1/2 opacity-0 hover:text-crimson-fg focus-visible:opacity-100 group-hover:opacity-100"
                    onClick={() => remove(c.id)}
                  />
                </li>
              ))}
            </ul>
          )}
        </nav>

        <section aria-label="Chat" className="flex min-h-0 flex-col rounded-md border border-line bg-surface-2 lg:col-span-9">
          <div className="flex flex-wrap items-center gap-2 border-b border-dashed border-line-strong px-3 py-2">
            <span className="label-mono">context&gt;</span>
            <div className="w-56">
              <Select aria-label="Project or external target context" value={scopeValue(active)} onChange={(e) => onScopeChange(e.target.value)}>
                <option value="">all projects &amp; targets</option>
                {projects.length > 0 && (
                  <optgroup label="Local projects">
                    {projects.map((p) => (
                      <option key={p.id} value={`p:${p.id}`}>
                        {p.name}
                      </option>
                    ))}
                  </optgroup>
                )}
                {targets.length > 0 && (
                  <optgroup label="External targets">
                    {targets.map((t) => (
                      <option key={t.id} value={`t:${t.id}`}>
                        {t.name} · {t.normalized_target}
                      </option>
                    ))}
                  </optgroup>
                )}
              </Select>
            </div>
            <div className="w-56">
              {targetId ? (
                <Select aria-label="External scan run context" value={extRunId ?? ''} onChange={(e) => setContext({ extRunId: e.target.value ? Number(e.target.value) : null })}>
                  <option value="">latest run</option>
                  {(runs.data ?? []).map((r) => (
                    <option key={r.id} value={r.id}>
                      {externalRunCode(r.id)} · {r.profile} · {r.findings_count} findings
                    </option>
                  ))}
                </Select>
              ) : (
                <Select aria-label="Scan context" value={scanId ?? ''} onChange={(e) => setContext({ scanId: e.target.value ? Number(e.target.value) : null })}>
                  <option value="">latest / all scans</option>
                  {scopedScans.map((s) => (
                    <option key={s.id} value={s.id}>
                      {scanCode(s.id)} · {s.project_name ?? ''} · {s.findings_count} findings
                    </option>
                  ))}
                </Select>
              )}
            </div>
            {ctx.error && <span className="font-mono text-2xs text-crimson-fg">! context unavailable: {ctx.error}</span>}
          </div>

          <div ref={scroller} className="min-h-0 flex-1 overflow-y-auto px-4 py-4" aria-live="polite">
            {!active || active.messages.length === 0 ? (
              <EmptyState
                code="ANALYST // READY"
                title="Ask about your scan results"
                description="The analyst only sees findings and evidence stored by your local and external scans. Pick a project or external target above to narrow it."
                className="h-full border-0 bg-none"
                action={
                  <div className="flex max-w-2xl flex-wrap justify-center gap-2">
                    {SUGGESTIONS.map((s) => (
                      <button
                        key={s}
                        type="button"
                        onClick={() => void ask(s)}
                        disabled={pending}
                        className="lift rounded-sm border border-line-strong bg-surface-1 px-2.5 py-1.5 text-left text-xs text-fg-muted hover:border-crimson-bright/60 hover:text-fg"
                      >
                        {s}
                      </button>
                    ))}
                  </div>
                }
              />
            ) : (
              <div className="flex flex-col gap-4">
                {active.messages.map((m) =>
                  m.role === 'user' ? (
                    <ChatBubble key={m.id} role="user">
                      {m.content}
                    </ChatBubble>
                  ) : (
                    <ChatBubble key={m.id} role="assistant" hypothesis={m.hypothesis !== false && !m.error} meta={m.model} sources={sources(m)}>
                      {m.error ? <span className="font-mono text-crimson-fg">! {m.content}</span> : m.content}
                      {m.warnings && m.warnings.length > 0 && (
                        <span className="mt-2 block font-mono text-2xs text-fg-subtle">{m.warnings.map((w) => `! ${w}`).join('\n')}</span>
                      )}
                      {m.evidence && m.evidence.length > 0 && (
                        <details className="mt-2">
                          <summary className="cursor-pointer font-mono text-2xs uppercase tracking-wider text-fg-subtle hover:text-fg">evidence used · {m.evidence.length}</summary>
                          <ul className="mt-1 flex flex-col gap-0.5 font-mono text-2xs text-fg-muted">
                            {m.evidence.map((ev, i) => (
                              <li key={i}>- {ev}</li>
                            ))}
                          </ul>
                        </details>
                      )}
                    </ChatBubble>
                  )
                )}
                {pending && <ChatBubble role="assistant" pending />}
              </div>
            )}
          </div>

          <form onSubmit={submit} className="flex items-end gap-2 border-t border-dashed border-line-strong p-3">
            <label htmlFor="analyst-input" className="sr-only">
              Question
            </label>
            <Textarea
              id="analyst-input"
              ref={input}
              rows={2}
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              onKeyDown={onKey}
              disabled={pending}
              placeholder="Ask about findings, priorities or fixes…  (Enter to send, Shift+Enter for a new line)"
              className="min-h-[52px] resize-none"
            />
            <Button type="submit" variant="primary" size="lg" leadingIcon={<Send />} disabled={!draft.trim() || pending} loading={pending}>
              Ask
            </Button>
          </form>
        </section>
      </div>
    </div>
  );
}
