import React, { useEffect, useState } from 'react';
import { RefreshCw, Save } from 'lucide-react';
import { api } from '../services/api';
import type { AppSettings, OllamaStatus, ToolStatus } from '../types';
import { PageHeader, StatusBadge } from '../components/ui/Badges';

export function SettingsPage({
  theme,
  onToggleTheme,
}: {
  theme: 'dark' | 'light';
  onToggleTheme: () => void;
}) {
  const [cfg, setCfg] = useState<AppSettings | null>(null);
  const [ollama, setOllama] = useState<OllamaStatus | null>(null);
  const [tools, setTools] = useState<ToolStatus[]>([]);
  const [savedMsg, setSavedMsg] = useState<string | null>(null);
  const [refreshingTools, setRefreshingTools] = useState(false);
  const [refreshingModels, setRefreshingModels] = useState(false);
  const [savingModel, setSavingModel] = useState(false);
  const [modelMsg, setModelMsg] = useState<string | null>(null);
  const [modelErr, setModelErr] = useState<string | null>(null);

  const load = async (refreshTools = false) => {
    const [s, o, t] = await Promise.all([
      api.getSettings(),
      api.getOllamaStatus(),
      api.getTools(refreshTools),
    ]);
    setCfg(s);
    setOllama(o);
    setTools(t);
  };

  useEffect(() => {
    load(false);
  }, []);

  const handleSave = async () => {
    if (!cfg) return;
    setSavedMsg(null);
    const updated = await api.updateSettings({
      ollama_base_url: cfg.ollama_base_url,
      ollama_default_model: cfg.ollama_default_model,
      allow_external_targets: cfg.allow_external_targets,
      require_approval_for_active_scans: cfg.require_approval_for_active_scans,
      require_approval_for_remediation: cfg.require_approval_for_remediation,
      default_tool_timeout_seconds: cfg.default_tool_timeout_seconds,
      theme,
    });
    setCfg(updated);
    const o = await api.getOllamaStatus();
    setOllama(o);
    setSavedMsg('Settings saved to SQLite.');
  };

  const refreshModels = async () => {
    setRefreshingModels(true);
    setModelErr(null);
    setModelMsg(null);
    try {
      const status = await api.getOllamaStatus();
      setOllama(status);
      if (!status.connected) {
        setModelErr(status.error || 'Ollama is disconnected.');
      }
    } catch (e: any) {
      setModelErr(e.message || 'Failed to refresh Ollama models.');
    } finally {
      setRefreshingModels(false);
    }
  };

  const handleSaveModel = async () => {
    if (!cfg) return;
    const chosen = (cfg.ollama_default_model || '').trim();
    if (!chosen) {
      setModelErr('Please select an installed model.');
      return;
    }
    setSavingModel(true);
    setModelErr(null);
    setModelMsg(null);
    try {
      const res = await api.setSelectedModel(chosen, cfg.ollama_base_url);
      setCfg({ ...cfg, ollama_default_model: res.selected_model, ollama_base_url: res.base_url });
      const status = await api.getOllamaStatus();
      setOllama(status);
      setModelMsg(`Active model saved: ${res.selected_model}`);
    } catch (e: any) {
      setModelErr(e.message || 'Failed to save selected model.');
    } finally {
      setSavingModel(false);
    }
  };

  const refreshTools = async () => {
    setRefreshingTools(true);
    try {
      const t = await api.getTools(true);
      setTools(t);
    } finally {
      setRefreshingTools(false);
    }
  };

  if (!cfg) return <div className="py-12 text-center text-sm text-muted">Loading settings...</div>;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Settings & Tool Manager"
        subtitle="Configure local Ollama connection, security policies, theme, and inspect installed scanner binaries."
      />

      {/* Model Manager */}
      <div className="cyber-card p-5">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-foreground">Model Manager (Ollama)</h2>
            <p className="text-xs text-muted">
              Active model:{' '}
              <span className="font-mono text-foreground">
                {ollama?.configured_model || cfg.ollama_default_model || 'None selected'}
              </span>
            </p>
          </div>
          <div className="flex items-center gap-2">
            <StatusBadge status={ollama?.connected ? (ollama.model_available ? 'available' : 'error') : 'failed'} />
            <button
              onClick={refreshModels}
              disabled={refreshingModels}
              className="cyber-btn-secondary py-1 text-xs"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${refreshingModels ? 'animate-spin' : ''}`} />
              Refresh Models
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          <div>
            <label className="mb-1 block text-xs text-muted">Ollama URL</label>
            <input
              className="cyber-input font-mono text-xs"
              value={cfg.ollama_base_url}
              onChange={(e) => setCfg({ ...cfg, ollama_base_url: e.target.value })}
            />
          </div>
          <div>
            <label className="mb-1 block text-xs text-muted">Installed Models</label>
            <div className="flex gap-2">
              <select
                className="cyber-input font-mono text-xs"
                value={cfg.ollama_default_model}
                onChange={(e) => setCfg({ ...cfg, ollama_default_model: e.target.value })}
                disabled={!ollama?.connected || (ollama?.models?.length ?? 0) === 0}
              >
                {!cfg.ollama_default_model && <option value="">Select an installed model...</option>}
                {(ollama?.models || []).map((m) => (
                  <option key={m.name} value={m.name}>
                    {m.name}
                    {m.size_gb !== null ? ` (${m.size_gb} GB` : ''}
                    {m.parameter_size ? `, ${m.parameter_size}` : ''}
                    {m.quantization_level ? `, ${m.quantization_level}` : ''}
                    {m.size_gb !== null ? ')' : ''}
                  </option>
                ))}
              </select>
              <button
                onClick={handleSaveModel}
                disabled={savingModel || !ollama?.connected || !cfg.ollama_default_model}
                className="cyber-btn-primary shrink-0 py-1.5 text-xs"
              >
                <Save className="h-3.5 w-3.5" />
                {savingModel ? 'Saving...' : 'Save'}
              </button>
            </div>
          </div>
        </div>

        {(ollama?.models || []).length > 0 && (
          <div className="mt-3 space-y-1.5">
            {(ollama?.models || []).map((m) => (
              <div
                key={m.name}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-elevated/40 px-3 py-2 text-xs"
              >
                <span className="font-mono font-medium text-foreground">{m.name}</span>
                <div className="flex flex-wrap items-center gap-3 text-[11px] text-muted">
                  {m.size_gb !== null && <span>Size: {m.size_gb} GB</span>}
                  {m.parameter_size && <span>Params: {m.parameter_size}</span>}
                  {m.quantization_level && <span>Quant: {m.quantization_level}</span>}
                  {m.resource_warning && <span className="text-yellow-400">{m.resource_warning}</span>}
                </div>
              </div>
            ))}
          </div>
        )}

        {ollama?.error && <p className="mt-2 text-xs text-yellow-400">{ollama.error}</p>}
        {modelErr && <p className="mt-2 text-xs text-red-400">{modelErr}</p>}
        {modelMsg && <p className="mt-2 text-xs text-emerald-400">{modelMsg}</p>}
      </div>

      {/* Security Policies */}
      <div className="cyber-card p-5">
        <h2 className="mb-4 text-sm font-semibold text-foreground">Security Policy & Workspace</h2>
        <div className="space-y-3 text-xs">
          <label className="flex items-center justify-between rounded-lg bg-elevated/40 p-3">
            <span>Require explicit approval for active scans (Nmap / ZAP active)</span>
            <input
              type="checkbox"
              checked={cfg.require_approval_for_active_scans}
              onChange={(e) => setCfg({ ...cfg, require_approval_for_active_scans: e.target.checked })}
              className="accent-violet-600"
            />
          </label>
          <label className="flex items-center justify-between rounded-lg bg-elevated/40 p-3">
            <span>Require explicit approval & backup before remediation edits</span>
            <input
              type="checkbox"
              checked={cfg.require_approval_for_remediation}
              onChange={(e) => setCfg({ ...cfg, require_approval_for_remediation: e.target.checked })}
              className="accent-violet-600"
            />
          </label>
          <label className="flex items-center justify-between rounded-lg bg-elevated/40 p-3">
            <span>Allow external non-localhost targets (keep OFF by default)</span>
            <input
              type="checkbox"
              checked={cfg.allow_external_targets}
              onChange={(e) => setCfg({ ...cfg, allow_external_targets: e.target.checked })}
              className="accent-violet-600"
            />
          </label>
          <div className="flex items-center justify-between rounded-lg bg-elevated/40 p-3">
            <span>Theme ({theme})</span>
            <button onClick={onToggleTheme} className="cyber-btn-secondary py-1 text-xs">
              Switch to {theme === 'dark' ? 'Light' : 'Dark'} Mode
            </button>
          </div>
          <div className="rounded-lg bg-elevated/40 p-3 font-mono text-[11px] text-muted">
            Workspace: {cfg.workspace_dir}
          </div>
        </div>

        <div className="mt-4 flex items-center gap-3">
          <button onClick={handleSave} className="cyber-btn-primary">
            <Save className="h-4 w-4" />
            Save Settings
          </button>
          {savedMsg && <span className="text-xs text-emerald-400">{savedMsg}</span>}
        </div>
      </div>

      {/* Tool Manager */}
      <div className="cyber-card p-5">
        <div className="mb-4 flex items-center justify-between">
          <div>
            <h2 className="text-sm font-semibold text-foreground">Security Tool Inventory</h2>
            <p className="text-xs text-muted">Official Windows installation instructions and live availability detection.</p>
          </div>
          <button onClick={refreshTools} disabled={refreshingTools} className="cyber-btn-secondary text-xs">
            <RefreshCw className={`h-3.5 w-3.5 ${refreshingTools ? 'animate-spin' : ''}`} />
            Re-detect Tools
          </button>
        </div>
        <div className="space-y-2.5">
          {tools.map((t) => (
            <div key={t.name} className="rounded-lg border border-line bg-elevated/40 p-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="text-sm font-semibold text-foreground">{t.display_name}</span>
                  <span className="rounded bg-surface px-1.5 py-0.5 font-mono text-[10px] text-muted">
                    {t.category}
                  </span>
                  {t.version && <span className="font-mono text-[11px] text-emerald-400">{t.version}</span>}
                </div>
                <StatusBadge status={t.status} />
              </div>
              {t.executable_path && (
                <div className="mt-1 truncate font-mono text-[10px] text-muted">{t.executable_path}</div>
              )}
              {!t.installed && (
                <div className="mt-1.5 text-yellow-300/90">Install: {t.install_method}</div>
              )}
              <div className="mt-1 text-muted">{t.notes}</div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
