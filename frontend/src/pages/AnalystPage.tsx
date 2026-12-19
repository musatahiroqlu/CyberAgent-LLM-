import React, { useEffect, useState } from 'react';
import { Bot, Send, ShieldAlert } from 'lucide-react';
import { api } from '../services/api';
import type { OllamaStatus, Project, Scan } from '../types';
import { PageHeader, SeverityBadge } from '../components/ui/Badges';

interface Message {
  role: 'user' | 'assistant';
  content: string;
  referenced?: { id: number; title: string; severity: string; detection_tool: string; affected_location: string }[];
  evidence?: string[];
  model?: string;
}

export function AnalystPage() {
  const [projects, setProjects] = useState<Project[]>([]);
  const [scans, setScans] = useState<Scan[]>([]);
  const [ollama, setOllama] = useState<OllamaStatus | null>(null);
  const [projectId, setProjectId] = useState<number | ''>('');
  const [scanId, setScanId] = useState<number | ''>('');
  const [question, setQuestion] = useState('');
  const [messages, setMessages] = useState<Message[]>([]);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    Promise.all([api.getProjects(), api.getScans(), api.getOllamaStatus()]).then(([p, s, o]) => {
      setProjects(p);
      setScans(s);
      setOllama(o);
    });
  }, []);

  const send = async (e: React.FormEvent) => {
    e.preventDefault();
    const q = question.trim();
    if (!q) return;
    setMessages((prev) => [...prev, { role: 'user', content: q }]);
    setQuestion('');
    setLoading(true);
    try {
      const res = await api.analystChat({
        question: q,
        project_id: projectId ? Number(projectId) : undefined,
        scan_id: scanId ? Number(scanId) : undefined,
      });
      setMessages((prev) => [
        ...prev,
        {
          role: 'assistant',
          content: res.answer,
          referenced: res.referenced_findings,
          evidence: res.evidence_summary,
          model: res.model_used,
        },
      ]);
    } catch (err: any) {
      setMessages((prev) => [...prev, { role: 'assistant', content: `Error: ${err.message}` }]);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div>
      <PageHeader
        title="AI Security Analyst"
        subtitle="Ask questions grounded strictly in your local project, scan results, and recorded tool evidence."
        actions={
          <span className="inline-flex items-center gap-2 rounded-full border border-line bg-elevated px-3 py-1.5 text-xs">
            <span className={`h-2 w-2 rounded-full ${ollama?.connected && ollama?.model_available ? 'bg-emerald-400' : 'bg-red-400'}`} />
            {ollama?.connected ? ollama.configured_model : 'Ollama Disconnected'}
          </span>
        }
      />

      <div className="cyber-card mb-4 grid grid-cols-1 gap-3 p-4 sm:grid-cols-2">
        <div>
          <label className="mb-1 block text-xs text-muted">Project Context</label>
          <select className="cyber-input" value={projectId} onChange={(e) => setProjectId(e.target.value ? Number(e.target.value) : '')}>
            <option value="">All Projects</option>
            {projects.map((p) => (
              <option key={p.id} value={p.id}>{p.name}</option>
            ))}
          </select>
        </div>
        <div>
          <label className="mb-1 block text-xs text-muted">Scan Context (Optional)</label>
          <select className="cyber-input" value={scanId} onChange={(e) => setScanId(e.target.value ? Number(e.target.value) : '')}>
            <option value="">Latest / All Scans</option>
            {scans.map((s) => (
              <option key={s.id} value={s.id}>#{s.id} — {s.project_name} ({s.findings_count} findings)</option>
            ))}
          </select>
        </div>
      </div>

      <div className="cyber-card flex h-[540px] flex-col">
        <div className="flex-1 space-y-4 overflow-y-auto p-5">
          {messages.length === 0 && (
            <div className="flex h-full flex-col items-center justify-center text-center text-sm text-muted">
              <Bot className="mb-3 h-10 w-10 text-violet-400/70" />
              <p className="font-medium text-foreground">Grounded Local Security Analyst</p>
              <p className="mt-1 max-w-md text-xs">
                Try asking: “Which findings should we prioritize first?” or “Explain the remediation steps for the SQL injection finding.”
              </p>
            </div>
          )}

          {messages.map((m, idx) => (
            <div key={idx} className={`flex ${m.role === 'user' ? 'justify-end' : 'justify-start'}`}>
              <div
                className={`max-w-[85%] rounded-xl p-4 text-sm ${
                  m.role === 'user'
                    ? 'bg-accent text-white'
                    : 'border border-line bg-elevated/60 text-foreground'
                }`}
              >
                {m.role === 'assistant' && m.model && (
                  <div className="mb-1.5 text-[10px] font-mono text-violet-300">
                    {m.model} • AI Analysis (hypothesis)
                  </div>
                )}
                <div className="whitespace-pre-wrap leading-relaxed">{m.content}</div>

                {m.referenced && m.referenced.length > 0 && (
                  <div className="mt-3 border-t border-line pt-2.5">
                    <div className="mb-1.5 flex items-center gap-1 text-[11px] font-semibold text-muted">
                      <ShieldAlert className="h-3.5 w-3.5" />
                      Referenced Findings
                    </div>
                    <div className="space-y-1">
                      {m.referenced.slice(0, 6).map((rf) => (
                        <div key={rf.id} className="flex items-center justify-between gap-2 rounded bg-surface/70 px-2.5 py-1 text-xs">
                          <span className="truncate">#{rf.id} {rf.title}</span>
                          <SeverityBadge severity={rf.severity} />
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            </div>
          ))}
          {loading && <div className="text-xs text-muted">Querying local Ollama model...</div>}
        </div>

        <form onSubmit={send} className="flex gap-2 border-t border-line p-4">
          <input
            className="cyber-input"
            placeholder="Ask about scan results, attack surface, prioritization, or fixes..."
            value={question}
            onChange={(e) => setQuestion(e.target.value)}
            disabled={loading}
          />
          <button type="submit" className="cyber-btn-primary shrink-0" disabled={loading || !question.trim()}>
            <Send className="h-4 w-4" />
            Ask
          </button>
        </form>
      </div>
    </div>
  );
}
