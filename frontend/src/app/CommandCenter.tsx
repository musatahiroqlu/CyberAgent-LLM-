import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Contrast, Hash, Keyboard, Play, Radar, ShieldAlert } from 'lucide-react';
import { api } from '../services/api';
import type { Finding, Scan } from '../types';
import { CommandPalette, SeverityDot, type Command } from '../components/ui';
import { useHotkeys, type Hotkey } from '../lib/hooks/useHotkeys';
import { findingCode, formatLocation, parseDate, relativeTime, scanCode } from '../lib/format';
import { focusPageSearch } from '../lib/pageSearch';
import { DEV_ITEMS, NAV } from './nav';
import { useTheme } from './providers/ThemeProvider';
import { ShortcutsDialog } from './ShortcutsDialog';

const RECENT_SCANS = 5;
const FINDING_RESULTS = 8;
const SEARCH_DEBOUNCE = 250;

/**
 * Hosts the command palette, the shortcuts dialog and every global keyboard shortcut.
 * Async palette sources (recent scans, finding search) use existing endpoints only.
 */
export function CommandCenter({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const navigate = useNavigate();
  const { toggleTheme } = useTheme();
  const [helpOpen, setHelpOpen] = useState(false);
  const [recentScans, setRecentScans] = useState<Scan[]>([]);
  const [query, setQuery] = useState('');
  const [found, setFound] = useState<{ q: string; items: Finding[] }>({ q: '', items: [] });
  const [searching, setSearching] = useState(false);
  const searchSeq = useRef(0);

  // ---- keyboard ---------------------------------------------------------------
  const hotkeys = useMemo<Hotkey[]>(() => {
    const nav = NAV.flatMap((s) => s.items)
      .filter((i) => i.shortcut)
      .map((i) => ({ combo: i.shortcut!.join(' '), handler: () => navigate(i.to) }));
    return [
      { combo: 'mod+k', allowInInputs: true, handler: () => onOpenChange(!open) },
      {
        combo: '/',
        handler: () => {
          if (!focusPageSearch()) onOpenChange(true);
        },
      },
      { combo: '?', handler: () => setHelpOpen((h) => !h) },
      ...nav,
    ];
  }, [navigate, onOpenChange, open]);

  // Shortcuts pause while a dialog owns the keyboard (palette, help); Esc is handled by the dialogs.
  useHotkeys(hotkeys, !helpOpen);

  // ---- async sources ----------------------------------------------------------
  useEffect(() => {
    if (!open) {
      setQuery('');
      setFound({ q: '', items: [] });
      return;
    }
    let alive = true;
    api
      .getScans()
      .then((scans) => {
        if (!alive) return;
        const sorted = [...scans].sort((a, b) => (parseDate(b.created_at)?.getTime() ?? 0) - (parseDate(a.created_at)?.getTime() ?? 0));
        setRecentScans(sorted.slice(0, RECENT_SCANS));
      })
      .catch(() => alive && setRecentScans([]));
    return () => {
      alive = false;
    };
  }, [open]);

  useEffect(() => {
    const q = query.trim();
    if (!open || q.length < 2 || /^#?\d+$/.test(q)) {
      setSearching(false);
      setFound({ q: '', items: [] });
      return;
    }
    setSearching(true);
    const id = ++searchSeq.current;
    const t = window.setTimeout(() => {
      api
        .getFindings({ search: q })
        .then((items) => id === searchSeq.current && setFound({ q, items: items.slice(0, FINDING_RESULTS) }))
        .catch(() => id === searchSeq.current && setFound({ q, items: [] }))
        .finally(() => id === searchSeq.current && setSearching(false));
    }, SEARCH_DEBOUNCE);
    return () => window.clearTimeout(t);
  }, [query, open]);

  const onQueryChange = useCallback((q: string) => setQuery(q), []);

  // ---- commands ---------------------------------------------------------------
  const commands = useMemo<Command[]>(() => {
    const actions: Command[] = [
      { id: 'act-new-scan', group: 'Actions', label: 'Start a new scan', icon: <Play />, keywords: ['run', 'assessment'], run: () => navigate('/scans/new') },
      { id: 'act-theme', group: 'Actions', label: 'Toggle theme', icon: <Contrast />, keywords: ['dark', 'light', 'appearance', 'mode'], run: toggleTheme },
      { id: 'act-help', group: 'Actions', label: 'Keyboard shortcuts', icon: <Keyboard />, shortcut: ['?'], keywords: ['help', 'keys', 'hotkeys'], run: () => setHelpOpen(true) },
    ];

    const num = /^#?\s*(\d+)$/.exec(query.trim());
    const jump: Command[] = num
      ? [
          { id: `jump-scan-${num[1]}`, group: 'Jump', label: `Open scan ${scanCode(Number(num[1]))}`, icon: <Hash />, pinned: true, run: () => navigate(`/scans/${num[1]}`) },
          { id: `jump-finding-${num[1]}`, group: 'Jump', label: `Open finding ${findingCode(Number(num[1]))}`, icon: <Hash />, pinned: true, run: () => navigate(`/findings?id=${num[1]}`) },
        ]
      : [];

    const scans: Command[] = recentScans.map((s) => ({
      id: `scan-${s.id}`,
      group: 'Recent scans',
      label: `${scanCode(s.id)} · ${s.project_name ?? `project ${s.project_id}`}`,
      hint: `${s.status.replace(/_/g, ' ')} · ${relativeTime(s.created_at)}`,
      icon: <Radar />,
      keywords: ['scan', String(s.id), s.target_display, s.status],
      run: () => navigate(`/scans/${s.id}`),
    }));

    const findings: Command[] =
      found.q && found.q === query.trim()
        ? found.items.map((f) => ({
            id: `finding-${f.id}`,
            group: 'Findings',
            label: f.title,
            hint: formatLocation(f.affected_location, f.line_number),
            icon: <SeverityDot severity={f.severity} size={10} labelled />,
            pinned: true,
            run: () => navigate(`/findings?id=${f.id}`),
          }))
        : [];

    const searchAll: Command[] =
      query.trim().length >= 2 && !num
        ? [
            {
              id: 'search-all',
              group: 'Findings',
              label: `Search all findings for “${query.trim()}”`,
              icon: <ShieldAlert />,
              pinned: true,
              run: () => navigate(`/findings?q=${encodeURIComponent(query.trim())}`),
            },
          ]
        : [];

    const pages: Command[] = NAV.flatMap((s) =>
      s.items.map(({ to, label, icon: Icon, shortcut, keywords }) => ({
        id: `nav-${to}`,
        group: 'Go to',
        label,
        hint: to,
        icon: <Icon />,
        shortcut,
        keywords: [s.label, ...(keywords ?? [])],
        run: () => navigate(to),
      }))
    );

    const dev: Command[] = DEV_ITEMS.map(({ to, label, icon: Icon, keywords }) => ({
      id: `dev-${to}`,
      group: 'Developer',
      label,
      hint: to,
      icon: <Icon />,
      keywords,
      run: () => navigate(to),
    }));

    return [...jump, ...actions, ...scans, ...findings, ...searchAll, ...pages, ...dev];
  }, [navigate, toggleTheme, recentScans, found, query]);

  return (
    <>
      <CommandPalette
        open={open}
        onClose={() => onOpenChange(false)}
        commands={commands}
        onQueryChange={onQueryChange}
        loading={searching}
        placeholder="Jump to a page, scan or finding… (try “sqli” or “#12”)"
      />
      <ShortcutsDialog open={helpOpen} onClose={() => setHelpOpen(false)} />
    </>
  );
}
