import React, { useEffect, useState } from 'react';
import { NavLink, useNavigate } from 'react-router-dom';
import {
  Activity,
  Bell,
  Bot,
  ChevronLeft,
  ChevronRight,
  FileText,
  FolderGit2,
  Globe,
  History,
  LayoutDashboard,
  Moon,
  Play,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sun,
  Wrench,
} from 'lucide-react';
import { clsx } from 'clsx';
import { api } from '../services/api';
import type { AuditLogItem, OllamaStatus } from '../types';

const NAV_ITEMS = [
  { to: '/', label: 'Dashboard', icon: LayoutDashboard, end: true },
  { to: '/projects', label: 'Projects & Targets', icon: FolderGit2 },
  { to: '/external-targets', label: 'External Targets', icon: Globe },
  { to: '/external-scans', label: 'External Scanning', icon: ShieldAlert },
  { to: '/scans/new', label: 'New Security Scan', icon: Play },
  { to: '/findings', label: 'Findings', icon: ShieldAlert },
  { to: '/analyst', label: 'AI Security Analyst', icon: Bot },
  { to: '/remediation', label: 'AI Remediation', icon: Wrench },
  { to: '/reports', label: 'Reports', icon: FileText },
  { to: '/history', label: 'Scan History', icon: History },
  { to: '/settings', label: 'Settings', icon: Settings },
];

export function AppLayout({
  children,
  theme,
  onToggleTheme,
}: {
  children: React.ReactNode;
  theme: 'dark' | 'light';
  onToggleTheme: () => void;
}) {
  const [collapsed, setCollapsed] = useState(false);
  const [activeScanId, setActiveScanId] = useState<number | null>(null);
  const [ollama, setOllama] = useState<OllamaStatus | null>(null);
  const [notifOpen, setNotifOpen] = useState(false);
  const [logs, setLogs] = useState<AuditLogItem[]>([]);
  const navigate = useNavigate();

  useEffect(() => {
    let mounted = true;
    const poll = async () => {
      try {
        const [d, o] = await Promise.all([api.getDashboard(), api.getOllamaStatus()]);
        if (!mounted) return;
        setActiveScanId(d.active_scan_id);
        setOllama(o);
      } catch {
        // backend may still be starting
      }
    };
    poll();
    const timer = window.setInterval(poll, 10000);
    return () => {
      mounted = false;
      window.clearInterval(timer);
    };
  }, []);

  const toggleNotifications = async () => {
    const next = !notifOpen;
    setNotifOpen(next);
    if (next) {
      try {
        const data = await api.getAuditLogs(10);
        setLogs(data);
      } catch {
        setLogs([]);
      }
    }
  };

  return (
    <div className="flex min-h-screen bg-canvas text-foreground">
      {/* Sidebar */}
      <aside
        className={clsx(
          'sticky top-0 flex h-screen flex-col border-r border-line bg-surface transition-all duration-200',
          collapsed ? 'w-[72px]' : 'w-64'
        )}
      >
        <div className="flex h-16 items-center justify-between border-b border-line px-4">
          <div className="flex items-center gap-2.5 overflow-hidden">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-gradient-to-br from-violet-600 to-emerald-500 text-white shadow-sm">
              <ShieldCheck className="h-5 w-5" />
            </div>
            {!collapsed && (
              <div className="truncate">
                <div className="text-sm font-bold tracking-tight text-foreground">CyberAgent</div>
                <div className="text-[11px] text-muted">Local Security Ops</div>
              </div>
            )}
          </div>
          <button
            onClick={() => setCollapsed((c) => !c)}
            className="rounded-md p-1 text-muted hover:bg-elevated hover:text-foreground"
            title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          >
            {collapsed ? <ChevronRight className="h-4 w-4" /> : <ChevronLeft className="h-4 w-4" />}
          </button>
        </div>

        <nav className="flex-1 space-y-1 overflow-y-auto px-3 py-4">
          {NAV_ITEMS.map(({ to, label, icon: Icon, end }) => (
            <NavLink
              key={to}
              to={to}
              end={end}
              className={({ isActive }) =>
                clsx(
                  'flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition',
                  isActive
                    ? 'bg-accent/15 text-violet-400 border border-accent/25'
                    : 'text-muted border border-transparent hover:bg-elevated hover:text-foreground'
                )
              }
              title={collapsed ? label : undefined}
            >
              <Icon className="h-4 w-4 shrink-0" />
              {!collapsed && <span className="truncate">{label}</span>}
            </NavLink>
          ))}
        </nav>

        {!collapsed && (
          <div className="border-t border-line p-4 text-xs text-muted">
            <div className="flex items-center gap-2">
              <span
                className={clsx(
                  'h-2 w-2 rounded-full',
                  ollama?.connected && ollama?.model_available
                    ? 'bg-emerald-400'
                    : ollama?.connected
                      ? 'bg-yellow-400'
                      : 'bg-red-400'
                )}
              />
              <span className="truncate font-medium text-foreground">
                {ollama?.connected ? 'Ollama Connected' : 'Ollama Offline'}
              </span>
            </div>
            <div className="mt-1 truncate font-mono text-[11px] opacity-80">
              {ollama?.configured_model || 'local model'}
            </div>
          </div>
        )}
      </aside>

      {/* Main Content */}
      <div className="flex flex-1 flex-col min-w-0">
        <header className="sticky top-0 z-20 flex h-16 items-center justify-between border-b border-line bg-surface/90 px-6 backdrop-blur">
          <div className="flex items-center gap-3">
            {activeScanId ? (
              <button
                onClick={() => navigate(`/scans/${activeScanId}`)}
                className="inline-flex items-center gap-2 rounded-full border border-violet-500/40 bg-violet-500/15 px-3 py-1 text-xs font-medium text-violet-300"
              >
                <Activity className="h-3.5 w-3.5 animate-pulse" />
                Scan #{activeScanId} Running — View Live
              </button>
            ) : (
              <span className="inline-flex items-center gap-2 rounded-full border border-line bg-elevated px-3 py-1 text-xs text-muted">
                <span className="h-2 w-2 rounded-full bg-emerald-400" />
                Local Policy Enforced (127.0.0.1)
              </span>
            )}
          </div>

          <div className="flex items-center gap-2 relative">
            <button
              onClick={onToggleTheme}
              className="rounded-lg border border-line bg-elevated p-2 text-muted transition hover:text-foreground"
              title="Toggle theme"
            >
              {theme === 'dark' ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>

            <button
              onClick={toggleNotifications}
              className="rounded-lg border border-line bg-elevated p-2 text-muted transition hover:text-foreground"
              title="Recent audit notifications"
            >
              <Bell className="h-4 w-4" />
            </button>

            {notifOpen && (
              <div className="absolute right-0 top-12 z-30 w-80 rounded-xl border border-line bg-card p-3 shadow-2xl">
                <div className="mb-2 flex items-center justify-between border-b border-line pb-2">
                  <span className="text-xs font-semibold text-foreground">Recent Activity</span>
                  <button
                    className="text-[11px] text-violet-400 hover:underline"
                    onClick={() => setNotifOpen(false)}
                  >
                    Close
                  </button>
                </div>
                <div className="max-h-64 space-y-2 overflow-y-auto">
                  {logs.length === 0 ? (
                    <p className="py-4 text-center text-xs text-muted">No recent events.</p>
                  ) : (
                    logs.map((l) => (
                      <div key={l.id} className="rounded-lg bg-elevated/70 p-2 text-xs">
                        <div className="font-medium text-foreground">{l.event_type.replace(/_/g, ' ')}</div>
                        <div className="truncate text-muted">{l.target || l.status}</div>
                      </div>
                    ))
                  )}
                </div>
              </div>
            )}

            <button
              onClick={() => navigate('/settings')}
              className="rounded-lg border border-line bg-elevated p-2 text-muted transition hover:text-foreground"
              title="Settings"
            >
              <Settings className="h-4 w-4" />
            </button>
          </div>
        </header>

        <main className="mx-auto w-full max-w-[1400px] flex-1 p-6">{children}</main>
      </div>
    </div>
  );
}
