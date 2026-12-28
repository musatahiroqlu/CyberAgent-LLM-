import {
  Bot,
  Component,
  FileText,
  FolderGit2,
  Globe,
  History,
  LayoutDashboard,
  Play,
  Radar,
  Settings,
  ShieldAlert,
  Wrench,
  type LucideIcon,
} from 'lucide-react';

export interface NavItem {
  to: string;
  label: string;
  icon: LucideIcon;
  end?: boolean;
  /** Keyboard sequence shown in the palette, e.g. ["g", "d"]. */
  shortcut?: string[];
  keywords?: string[];
}

export interface NavSection {
  id: string;
  label: string;
  items: NavItem[];
}

export const NAV: NavSection[] = [
  {
    id: 'operations',
    label: 'Operations',
    items: [
      { to: '/', label: 'Dashboard', icon: LayoutDashboard, end: true, shortcut: ['g', 'd'], keywords: ['home', 'overview'] },
      { to: '/projects', label: 'Projects', icon: FolderGit2, shortcut: ['g', 'p'], keywords: ['targets', 'workspace'] },
      { to: '/scans/new', label: 'New Scan', icon: Play, shortcut: ['g', 'n'], keywords: ['start', 'assessment', 'run'] },
      { to: '/external-targets', label: 'External Targets', icon: Globe, keywords: ['domain', 'scope', 'authorization'] },
      { to: '/external-scans', label: 'External Scans', icon: Radar, keywords: ['recon', 'zap', 'nmap'] },
    ],
  },
  {
    id: 'analysis',
    label: 'Analysis',
    items: [
      { to: '/findings', label: 'Findings', icon: ShieldAlert, shortcut: ['g', 'f'], keywords: ['vulnerabilities', 'issues', 'triage'] },
      { to: '/analyst', label: 'AI Analyst', icon: Bot, shortcut: ['g', 'a'], keywords: ['chat', 'ask', 'llm', 'ollama'] },
      { to: '/remediation', label: 'Remediation', icon: Wrench, shortcut: ['g', 'r'], keywords: ['fix', 'patch', 'diff'] },
      { to: '/reports', label: 'Reports', icon: FileText, keywords: ['export', 'html', 'json', 'markdown'] },
      { to: '/history', label: 'History', icon: History, shortcut: ['g', 's'], keywords: ['scans', 'compare', 'diff'] },
    ],
  },
  {
    id: 'system',
    label: 'System',
    items: [
      { to: '/settings', label: 'Settings', icon: Settings, keywords: ['config', 'model', 'tools'] },
    ],
  },
];

export const NAV_ITEMS: NavItem[] = NAV.flatMap((s) => s.items);

/** Developer-only pages: reachable by URL and the command palette, never shown in the sidebar. */
export const DEV_ITEMS: NavItem[] = [
  { to: '/ui-kit', label: 'UI Kit (developer)', icon: Component, keywords: ['components', 'design system', 'primitives'] },
];

const SEGMENT_LABELS: Record<string, string> = {
  projects: 'projects',
  scans: 'scans',
  new: 'new',
  findings: 'findings',
  analyst: 'analyst',
  remediation: 'remediation',
  reports: 'reports',
  history: 'history',
  settings: 'settings',
  'external-targets': 'external-targets',
  'external-scans': 'external-scans',
  'ui-kit': 'ui-kit',
};

export interface Crumb {
  label: string;
  to: string;
}

/** "/scans/12" → cyberagent > scans > #12 */
export function breadcrumbs(pathname: string): Crumb[] {
  const parts = pathname.split('/').filter(Boolean);
  const crumbs: Crumb[] = [{ label: 'cyberagent', to: '/' }];
  if (parts.length === 0) {
    crumbs.push({ label: 'dashboard', to: '/' });
    return crumbs;
  }
  let acc = '';
  for (const p of parts) {
    acc += `/${p}`;
    const label = SEGMENT_LABELS[p] ?? (/^\d+$/.test(p) ? `#${p}` : decodeURIComponent(p));
    // "/scans" has no page of its own; point it at history
    crumbs.push({ label, to: acc === '/scans' ? '/history' : acc });
  }
  return crumbs;
}
