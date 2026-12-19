import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Eye, Globe, Plus, ShieldOff, SlidersHorizontal, Trash2 } from 'lucide-react';
import { api } from '../services/api';
import type { ExternalTargetItem } from '../types';
import { PageHeader, StatusBadge } from '../components/ui/Badges';

const AUTH_CONFIRM_TEXT =
  'I confirm that I own this target or have explicit authorization from its owner to perform security assessments within the configured scope.';

export function ExternalTargetsPage() {
  const [targets, setTargets] = useState<ExternalTargetItem[]>([]);
  const [showForm, setShowForm] = useState(false);
  const [name, setName] = useState('');
  const [rawInput, setRawInput] = useState('');
  const [description, setDescription] = useState('');
  const [confirmAuth, setConfirmAuth] = useState(false);
  const [authNotes, setAuthNotes] = useState('');
  const [preview, setPreview] = useState<{
    valid: boolean;
    target_type?: string;
    normalized_target?: string;
    error?: string;
  } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const load = async () => {
    try {
      const data = await api.getExternalTargets();
      setTargets(data);
    } catch (e: any) {
      setError(e.message);
    }
  };

  useEffect(() => {
    load();
  }, []);

  useEffect(() => {
    const trimmed = rawInput.trim();
    if (!trimmed) {
      setPreview(null);
      return;
    }
    const timer = window.setTimeout(async () => {
      try {
        const res = await api.validateExternalTarget(trimmed);
        setPreview(res);
      } catch {
        setPreview(null);
      }
    }, 250);
    return () => window.clearTimeout(timer);
  }, [rawInput]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      await api.createExternalTarget({
        name,
        raw_input: rawInput,
        description,
        confirm_authorization: confirmAuth,
        authorization_notes: authNotes,
      });
      setName('');
      setRawInput('');
      setDescription('');
      setConfirmAuth(false);
      setAuthNotes('');
      setPreview(null);
      setShowForm(false);
      await load();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setSubmitting(false);
    }
  };

  const handleRevoke = async (t: ExternalTargetItem) => {
    if (!window.confirm(`Revoke authorization for "${t.normalized_target}"?`)) return;
    await api.revokeExternalAuth(t.id, 'Revoked from targets table');
    await load();
  };

  const handleDelete = async (t: ExternalTargetItem) => {
    if (!window.confirm(`Delete external target "${t.name}" (${t.normalized_target})?`)) return;
    await api.deleteExternalTarget(t.id);
    await load();
  };

  return (
    <div>
      <PageHeader
        title="Internet Security Assessment — External Targets"
        subtitle="Register external domains, URLs, and public IPs with explicit authorization and restrictive scope. No scanning is performed here."
        actions={
          <button onClick={() => setShowForm((s) => !s)} className="cyber-btn-primary">
            <Plus className="h-4 w-4" />
            {showForm ? 'Close Form' : 'Add External Target'}
          </button>
        }
      />

      {error && (
        <div className="mb-4 rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-400">
          {error}
        </div>
      )}

      {showForm && (
        <form onSubmit={handleCreate} className="cyber-card mb-6 space-y-4 p-5">
          <div className="flex items-center gap-2 text-sm font-semibold text-foreground">
            <Globe className="h-4 w-4 text-violet-400" />
            Register External Target
          </div>
          <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
            <div>
              <label className="mb-1 block text-xs text-muted">Target Name</label>
              <input
                className="cyber-input"
                required
                placeholder="e.g., Production Portal"
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-muted">Domain, URL, or Public IP</label>
              <input
                className="cyber-input font-mono text-xs"
                required
                placeholder="example.com | https://example.com/app | 203.0.113.10"
                value={rawInput}
                onChange={(e) => setRawInput(e.target.value)}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-muted">Description</label>
              <input
                className="cyber-input"
                placeholder="Optional scope or ownership notes"
                value={description}
                onChange={(e) => setDescription(e.target.value)}
              />
            </div>
          </div>

          {preview && (
            <div
              className={`rounded-lg border p-3 text-xs ${
                preview.valid
                  ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                  : 'border-red-500/30 bg-red-500/10 text-red-400'
              }`}
            >
              {preview.valid ? (
                <div className="flex flex-wrap gap-4">
                  <span>Detected Type: <strong className="uppercase">{preview.target_type}</strong></span>
                  <span>Normalized: <code className="font-mono">{preview.normalized_target}</code></span>
                  <span>Authorization: <strong>{confirmAuth ? 'Approved' : 'Pending'}</strong></span>
                </div>
              ) : (
                <span>Validation error: {preview.error}</span>
              )}
            </div>
          )}

          <div className="space-y-2 rounded-lg border border-line bg-elevated/40 p-3 text-xs">
            <label className="flex cursor-pointer items-start gap-2.5 text-foreground">
              <input
                type="checkbox"
                checked={confirmAuth}
                onChange={(e) => setConfirmAuth(e.target.checked)}
                className="mt-0.5 accent-violet-600"
              />
              <span>{AUTH_CONFIRM_TEXT}</span>
            </label>
            {confirmAuth && (
              <input
                className="cyber-input mt-2 text-xs"
                placeholder="Optional authorization notes (e.g., ticket or scope reference)"
                value={authNotes}
                onChange={(e) => setAuthNotes(e.target.value)}
              />
            )}
          </div>

          <div className="flex justify-end gap-2">
            <button type="button" onClick={() => setShowForm(false)} className="cyber-btn-secondary">
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting || (preview !== null && !preview.valid)}
              className="cyber-btn-primary"
            >
              {submitting ? 'Saving...' : 'Save External Target'}
            </button>
          </div>
        </form>
      )}

      <div className="cyber-card overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-line bg-elevated/40 text-xs uppercase text-muted">
            <tr>
              <th className="px-4 py-3">Target Name</th>
              <th className="px-4 py-3">Normalized Target</th>
              <th className="px-4 py-3">Type</th>
              <th className="px-4 py-3">Authorization</th>
              <th className="px-4 py-3">Scope</th>
              <th className="px-4 py-3">Created</th>
              <th className="px-4 py-3 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-line">
            {targets.length === 0 ? (
              <tr>
                <td colSpan={7} className="px-4 py-10 text-center text-muted">
                  No external targets registered yet.
                </td>
              </tr>
            ) : (
              targets.map((t) => (
                <tr key={t.id} className="hover:bg-elevated/30">
                  <td className="px-4 py-3 font-medium text-foreground">{t.name}</td>
                  <td className="px-4 py-3 font-mono text-xs text-muted">{t.normalized_target}</td>
                  <td className="px-4 py-3 text-xs uppercase text-muted">{t.target_type}</td>
                  <td className="px-4 py-3">
                    <StatusBadge
                      status={
                        t.authorization.authorization_status === 'approved'
                          ? 'available'
                          : t.authorization.authorization_status === 'revoked'
                            ? 'failed'
                            : 'pending'
                      }
                    />
                  </td>
                  <td className="px-4 py-3 text-xs text-muted">
                    {t.scope.approved_hostnames.length} host(s), {t.scope.approved_ips.length} IP(s)
                  </td>
                  <td className="px-4 py-3 text-xs text-muted">
                    {new Date(t.created_at).toLocaleDateString()}
                  </td>
                  <td className="px-4 py-3">
                    <div className="flex justify-end gap-1.5">
                      <Link
                        to={`/external-targets/${t.id}`}
                        className="rounded p-1.5 text-muted hover:bg-elevated hover:text-foreground"
                        title="View Details & Scope"
                      >
                        <Eye className="h-4 w-4" />
                      </Link>
                      <Link
                        to={`/external-targets/${t.id}#scope`}
                        className="rounded p-1.5 text-muted hover:bg-elevated hover:text-violet-400"
                        title="Configure Scope"
                      >
                        <SlidersHorizontal className="h-4 w-4" />
                      </Link>
                      {t.authorization.authorization_status === 'approved' && (
                        <button
                          onClick={() => handleRevoke(t)}
                          className="rounded p-1.5 text-muted hover:bg-elevated hover:text-yellow-400"
                          title="Revoke Authorization"
                        >
                          <ShieldOff className="h-4 w-4" />
                        </button>
                      )}
                      <button
                        onClick={() => handleDelete(t)}
                        className="rounded p-1.5 text-muted hover:bg-red-500/15 hover:text-red-400"
                        title="Delete"
                      >
                        <Trash2 className="h-4 w-4" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
