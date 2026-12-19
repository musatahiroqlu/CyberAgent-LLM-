import React, { useEffect, useState } from 'react';
import { FolderPlus, Globe, Plus, Server, Trash2, FolderGit2 } from 'lucide-react';
import { api } from '../services/api';
import type { Project } from '../types';
import { PageHeader } from '../components/ui/Badges';

export function ProjectsPage() {
  const [projects, setProjects] = useState<Project[]>([]);
  const [dirs, setDirs] = useState<{ name: string; path: string }[]>([]);
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [sourcePath, setSourcePath] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [targetForm, setTargetForm] = useState<{
    projectId: number | null;
    name: string;
    target_type: 'web_app' | 'source_dir' | 'local_host';
    value: string;
  }>({ projectId: null, name: '', target_type: 'web_app', value: 'http://localhost:3000' });

  const load = async () => {
    try {
      const [p, d] = await Promise.all([api.getProjects(), api.getWorkspaceDirs()]);
      setProjects(p);
      setDirs(d);
    } catch (e: any) {
      setError(e.message);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      await api.createProject({ name, description, source_path: sourcePath || null });
      setName('');
      setDescription('');
      setSourcePath('');
      await load();
    } catch (err: any) {
      setError(err.message);
    }
  };

  const handleDeleteProject = async (id: number, projName: string) => {
    if (!window.confirm(`Delete project "${projName}" and all its scans/findings?`)) return;
    try {
      await api.deleteProject(id);
      await load();
    } catch (err: any) {
      setError(err.message);
    }
  };

  const handleAddTarget = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!targetForm.projectId) return;
    setError(null);
    try {
      await api.addTarget(targetForm.projectId, {
        name: targetForm.name || 'Local Target',
        target_type: targetForm.target_type,
        value: targetForm.value,
      });
      setTargetForm({ projectId: null, name: '', target_type: 'web_app', value: 'http://localhost:3000' });
      await load();
    } catch (err: any) {
      setError(err.message);
    }
  };

  return (
    <div>
      <PageHeader
        title="Projects & Authorized Targets"
        subtitle="Manage local source-code directories and authorized localhost web applications. External targets are blocked by default."
      />

      {error && (
        <div className="mb-4 rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-400">
          {error}
        </div>
      )}

      {/* Create Project Form */}
      <form onSubmit={handleCreate} className="cyber-card mb-6 p-5">
        <div className="mb-4 flex items-center gap-2 text-sm font-semibold text-foreground">
          <FolderPlus className="h-4 w-4 text-violet-400" />
          Create Assessment Project
        </div>
        <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
          <div>
            <label className="mb-1 block text-xs text-muted">Project Name</label>
            <input
              className="cyber-input"
              required
              placeholder="e.g., Vulnerable Sample App"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </div>
          <div>
            <label className="mb-1 block text-xs text-muted">Local Source Directory (inside workspace)</label>
            <select
              className="cyber-input"
              value={sourcePath}
              onChange={(e) => setSourcePath(e.target.value)}
            >
              <option value="">None (web/host target only)</option>
              {dirs.map((d) => (
                <option key={d.path} value={d.path}>
                  {d.name} ({d.path})
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="mb-1 block text-xs text-muted">Description</label>
            <input
              className="cyber-input"
              placeholder="Scope and assessment notes"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
            />
          </div>
        </div>
        <div className="mt-4 flex justify-end">
          <button type="submit" className="cyber-btn-primary">
            <Plus className="h-4 w-4" />
            Create Project
          </button>
        </div>
      </form>

      {/* Projects List */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {projects.length === 0 ? (
          <div className="cyber-card col-span-full p-10 text-center text-sm text-muted">
            No projects yet. Create one above and select a local folder from <code>agent_workspace/projects/</code>.
          </div>
        ) : (
          projects.map((p) => (
            <div key={p.id} className="cyber-card p-5">
              <div className="flex items-start justify-between gap-3">
                <div>
                  <div className="flex items-center gap-2">
                    <FolderGit2 className="h-4 w-4 text-violet-400" />
                    <h3 className="text-base font-semibold text-foreground">{p.name}</h3>
                  </div>
                  <p className="mt-1 text-xs text-muted">{p.description || 'No description provided.'}</p>
                </div>
                <button
                  onClick={() => handleDeleteProject(p.id, p.name)}
                  className="rounded-lg p-1.5 text-muted transition hover:bg-red-500/15 hover:text-red-400"
                  title="Delete project"
                >
                  <Trash2 className="h-4 w-4" />
                </button>
              </div>

              <div className="mt-3 flex flex-wrap gap-3 text-xs text-muted">
                <span>{p.scans_count} scan(s)</span>
                <span>•</span>
                <span>{p.findings_count} finding(s)</span>
                {p.tech_stack.frameworks && p.tech_stack.frameworks.length > 0 && (
                  <>
                    <span>•</span>
                    <span className="text-emerald-400">{p.tech_stack.frameworks.join(', ')}</span>
                  </>
                )}
              </div>

              <div className="mt-4 border-t border-line pt-3">
                <div className="mb-2 flex items-center justify-between">
                  <span className="text-xs font-semibold uppercase tracking-wider text-muted">
                    Authorized Targets
                  </span>
                  <button
                    className="text-xs text-violet-400 hover:underline"
                    onClick={() =>
                      setTargetForm({
                        projectId: p.id,
                        name: '',
                        target_type: 'web_app',
                        value: 'http://localhost:3000',
                      })
                    }
                  >
                    + Register Target
                  </button>
                </div>

                {p.targets.length === 0 ? (
                  <p className="text-xs text-muted">No targets registered.</p>
                ) : (
                  <div className="space-y-1.5">
                    {p.targets.map((t) => (
                      <div
                        key={t.id}
                        className="flex items-center justify-between rounded-lg bg-elevated/50 px-3 py-2 text-xs"
                      >
                        <div className="flex min-w-0 items-center gap-2">
                          {t.target_type === 'web_app' ? (
                            <Globe className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
                          ) : t.target_type === 'local_host' ? (
                            <Server className="h-3.5 w-3.5 shrink-0 text-sky-400" />
                          ) : (
                            <FolderGit2 className="h-3.5 w-3.5 shrink-0 text-violet-400" />
                          )}
                          <span className="font-medium text-foreground">{t.name}</span>
                          <span className="truncate font-mono text-[11px] text-muted">{t.value}</span>
                        </div>
                        <button
                          onClick={async () => {
                            await api.deleteTarget(t.id);
                            load();
                          }}
                          className="ml-2 text-muted hover:text-red-400"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    ))}
                  </div>
                )}

                {targetForm.projectId === p.id && (
                  <form onSubmit={handleAddTarget} className="mt-3 space-y-2 rounded-lg border border-violet-500/30 bg-surface p-3">
                    <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                      <input
                        className="cyber-input text-xs"
                        placeholder="Target Name (e.g., Juice Shop)"
                        required
                        value={targetForm.name}
                        onChange={(e) => setTargetForm((s) => ({ ...s, name: e.target.value }))}
                      />
                      <select
                        className="cyber-input text-xs"
                        value={targetForm.target_type}
                        onChange={(e) =>
                          setTargetForm((s) => ({
                            ...s,
                            target_type: e.target.value as any,
                            value: e.target.value === 'local_host' ? '127.0.0.1' : 'http://localhost:3000',
                          }))
                        }
                      >
                        <option value="web_app">Local Web App (URL)</option>
                        <option value="local_host">Local Host / IP</option>
                      </select>
                      <input
                        className="cyber-input text-xs font-mono"
                        required
                        value={targetForm.value}
                        onChange={(e) => setTargetForm((s) => ({ ...s, value: e.target.value }))}
                      />
                    </div>
                    <div className="flex justify-end gap-2">
                      <button
                        type="button"
                        className="cyber-btn-secondary py-1 text-xs"
                        onClick={() => setTargetForm((s) => ({ ...s, projectId: null }))}
                      >
                        Cancel
                      </button>
                      <button type="submit" className="cyber-btn-primary py-1 text-xs">
                        Save Target
                      </button>
                    </div>
                  </form>
                )}
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
}
