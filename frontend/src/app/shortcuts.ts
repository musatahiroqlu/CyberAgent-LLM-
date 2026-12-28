import { MOD_LABEL } from '../lib/hooks/useHotkeys';
import { NAV } from './nav';

export interface ShortcutDoc {
  keys: string[];
  /** How keys combine: pressed together (+), typed in order (then), or alternatives (/). Default +. */
  join?: '+' | 'then' | '/';
  label: string;
}

export interface ShortcutGroup {
  title: string;
  items: ShortcutDoc[];
}

/** Single source for the "?" help dialog. Keep in sync with the handlers in CommandCenter. */
export function shortcutGroups(): ShortcutGroup[] {
  return [
    {
      title: 'Global',
      items: [
        { keys: [MOD_LABEL, 'K'], label: 'Open command palette' },
        { keys: ['/'], label: 'Search on this page (palette if the page has none)' },
        { keys: ['?'], label: 'Show keyboard shortcuts' },
        { keys: ['Esc'], label: 'Close dialog, drawer or palette' },
      ],
    },
    {
      title: 'Go to',
      items: NAV.flatMap((s) => s.items)
        .filter((i) => i.shortcut)
        .map((i) => ({ keys: i.shortcut!, join: 'then', label: i.label })),
    },
    {
      title: 'Tables',
      items: [
        { keys: ['↑', '↓'], join: '/', label: 'Move between rows' },
        { keys: ['Enter'], label: 'Open row detail' },
        { keys: ['Space'], label: 'Select row' },
        { keys: ['Shift', 'Click'], label: 'Select a range of rows' },
      ],
    },
    {
      title: 'Command palette',
      items: [
        { keys: ['↑', '↓'], join: '/', label: 'Move between results' },
        { keys: ['Enter'], label: 'Run result' },
        { keys: ['#', '12'], join: 'then', label: 'Type a number to jump to a scan or finding' },
      ],
    },
  ];
}
