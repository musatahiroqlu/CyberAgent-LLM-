import { Fragment } from 'react';
import { Link, useLocation } from 'react-router-dom';
import { Menu, Moon, Search, Sun } from 'lucide-react';
import { cn } from '../../lib/cn';
import { MOD_LABEL } from '../../lib/hooks/useHotkeys';
import type { StatusTone } from '../../lib/status';
import { IconButton, Kbd, StatusDot, Tooltip } from '../../components/ui';
import { breadcrumbs } from '../nav';
import { useConnection, type LinkState } from '../providers/ConnectionProvider';
import { useTheme } from '../providers/ThemeProvider';

const TONE: Record<LinkState, StatusTone> = { up: 'ok', degraded: 'warn', down: 'risk', unknown: 'idle' };
const WORD: Record<LinkState, string> = { up: 'online', degraded: 'degraded', down: 'offline', unknown: 'checking' };

function Link3({ name, state, detail }: { name: string; state: LinkState; detail: string }) {
  return (
    <Tooltip
      align="end"
      content={
        <span className="flex flex-col gap-0.5">
          <span className="text-fg">
            {name}: {WORD[state]}
          </span>
          <span className="text-fg-subtle">{detail}</span>
        </span>
      }
    >
      <button
        type="button"
        aria-label={`${name} ${WORD[state]}`}
        className="flex h-7 items-center gap-1.5 rounded-sm px-1.5 font-mono text-label uppercase tracking-wider text-fg-subtle hover:bg-surface-2 hover:text-fg"
      >
        <StatusDot tone={TONE[state]} className={state === 'up' && name === 'ws' ? 'animate-ca-pulse' : undefined} />
        <span className="hidden xl:inline">{name}</span>
      </button>
    </Tooltip>
  );
}

export interface TopbarProps {
  onOpenPalette: () => void;
  onOpenMobileNav: () => void;
}

export function Topbar({ onOpenPalette, onOpenMobileNav }: TopbarProps) {
  const { pathname } = useLocation();
  const crumbs = breadcrumbs(pathname);
  const { theme, toggleTheme } = useTheme();
  const { backend, ollama, ws, ollamaStatus, activeScanId, lastChecked } = useConnection();
  const checked = lastChecked ? `checked ${lastChecked.toLocaleTimeString([], { hour12: false })}` : 'not checked yet';

  return (
    <header className="sticky top-0 z-30 flex h-topbar shrink-0 items-center gap-3 border-b border-line bg-canvas/95 px-4 backdrop-blur-[2px] lg:px-6">
      <IconButton label="Open navigation" icon={<Menu />} className="lg:hidden" onClick={onOpenMobileNav} />

      <nav aria-label="Breadcrumb" className="min-w-0 flex-1 lg:flex-none lg:basis-1/3">
        <ol className="flex min-w-0 items-center gap-1.5 font-mono text-xs">
          {crumbs.map((c, i) => {
            const last = i === crumbs.length - 1;
            return (
              <Fragment key={c.to + i}>
                {i > 0 && (
                  <li aria-hidden className="text-crimson-fg">
                    &gt;
                  </li>
                )}
                <li className={cn('truncate', i === 0 && 'hidden sm:block')}>
                  {last ? (
                    <span aria-current="page" className="text-fg">
                      {c.label}
                    </span>
                  ) : (
                    <Link to={c.to} className="text-fg-subtle hover:text-fg">
                      {c.label}
                    </Link>
                  )}
                </li>
              </Fragment>
            );
          })}
        </ol>
      </nav>

      <div className="hidden flex-1 justify-center md:flex">
        <button
          type="button"
          onClick={onOpenPalette}
          aria-label="Open command palette"
          aria-keyshortcuts="Control+K Meta+K"
          className="flex h-8 w-full max-w-md items-center gap-2 rounded-sm border border-line-strong bg-surface-1 px-2.5 text-left font-mono text-xs text-fg-subtle transition-colors duration-fast hover:border-fg-subtle hover:text-fg-muted"
        >
          <Search aria-hidden className="h-3.5 w-3.5" />
          <span className="flex-1 truncate">Jump to, search findings, run…</span>
          <span className="flex items-center gap-1">
            <Kbd>{MOD_LABEL}</Kbd>
            <Kbd>K</Kbd>
          </span>
        </button>
      </div>

      <div className="flex items-center gap-1 lg:basis-1/3 lg:justify-end">
        <IconButton label="Open command palette" icon={<Search />} className="md:hidden" onClick={onOpenPalette} />
        {activeScanId !== null && (
          <Link
            to={`/scans/${activeScanId}`}
            className="mr-1 hidden h-7 items-center gap-2 rounded-sm border border-emerald-bright/50 px-2 font-mono text-2xs uppercase tracking-wider text-emerald-fg hover:bg-emerald-bright/10 sm:inline-flex"
          >
            <StatusDot tone="live" />
            SCN-{activeScanId} live
          </Link>
        )}
        <div role="group" aria-label="Connection status" className="flex items-center border-r border-line pr-1">
          <Link3 name="backend" state={backend} detail={`FastAPI /api · ${checked}`} />
          <Link3
            name="ollama"
            state={ollama}
            detail={ollamaStatus ? `${ollamaStatus.configured_model}${ollamaStatus.model_available ? '' : ' (model missing)'}` : 'status unavailable'}
          />
          <Link3 name="ws" state={ws} detail="live scan stream /ws/scans" />
        </div>
        <IconButton
          label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
          icon={theme === 'dark' ? <Sun /> : <Moon />}
          onClick={toggleTheme}
        />
      </div>
    </header>
  );
}
