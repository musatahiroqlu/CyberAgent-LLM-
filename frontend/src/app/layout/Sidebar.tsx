import { NavLink } from 'react-router-dom';
import { PanelLeftClose, PanelLeftOpen } from 'lucide-react';
import { cn } from '../../lib/cn';
import { NAV } from '../nav';

export interface SidebarProps {
  collapsed: boolean;
  onToggleCollapsed?: () => void;
  /** Called after a navigation (closes the mobile drawer). */
  onNavigate?: () => void;
  className?: string;
}

export function Sidebar({ collapsed, onToggleCollapsed, onNavigate, className }: SidebarProps) {
  return (
    <div className={cn('flex h-full flex-col bg-surface-1', className)}>
      <div className={cn('flex h-topbar shrink-0 items-center border-b border-line', collapsed ? 'justify-center px-0' : 'px-4')}>
        <NavLink to="/" onClick={onNavigate} className="group flex items-baseline gap-0.5 font-mono font-semibold tracking-tight" aria-label="CyberAgent home">
          {collapsed ? (
            <span className="text-md text-fg">
              C<span className="text-crimson-fg">//</span>
            </span>
          ) : (
            <>
              <span className="text-md text-fg">CYBERAGENT</span>
              <span className="text-md text-crimson-fg">//</span>
              <span aria-hidden className="ml-1 animate-ca-blink text-emerald-fg">_</span>
            </>
          )}
        </NavLink>
      </div>

      <nav aria-label="Primary" className="min-h-0 flex-1 overflow-y-auto overflow-x-hidden py-3">
        {NAV.map((section, si) => (
          <div key={section.id} className={cn(si > 0 && 'mt-4')}>
            {collapsed ? (
              si > 0 && <hr aria-hidden className="divider-dashed mx-3 mb-3" />
            ) : (
              <div className="label-mono mb-1.5 px-4 text-label">
                <span aria-hidden className="text-fg-subtle/60">{String(si + 1).padStart(2, '0')} </span>
                {section.label}
              </div>
            )}
            <ul className="flex flex-col">
              {section.items.map(({ to, label, icon: Icon, end }) => (
                <li key={to}>
                  <NavLink
                    to={to}
                    end={end}
                    onClick={onNavigate}
                    aria-label={collapsed ? label : undefined}
                    title={collapsed ? label : undefined}
                    className={({ isActive }) =>
                      cn(
                        'relative flex h-9 items-center gap-3 text-sm transition-colors duration-fast',
                        collapsed ? 'justify-center px-0' : 'px-4',
                        isActive ? 'bg-surface-3 text-fg' : 'text-fg-muted hover:bg-surface-2 hover:text-fg'
                      )
                    }
                  >
                    {({ isActive }) => (
                      <>
                        <span aria-hidden className={cn('absolute inset-y-0 left-0 w-0.5', isActive ? 'bg-crimson-bright' : 'bg-transparent')} />
                        <Icon aria-hidden className={cn('h-4 w-4 shrink-0', isActive ? 'text-crimson-fg' : 'text-fg-subtle')} />
                        {!collapsed && <span className="truncate">{label}</span>}
                      </>
                    )}
                  </NavLink>
                </li>
              ))}
            </ul>
          </div>
        ))}
      </nav>

      {onToggleCollapsed && (
        <div className="shrink-0 border-t border-line p-2">
          <button
            type="button"
            onClick={onToggleCollapsed}
            aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            aria-expanded={!collapsed}
            className={cn(
              'flex h-8 w-full items-center gap-2 rounded-sm font-mono text-2xs uppercase tracking-wider text-fg-subtle transition-colors duration-fast hover:bg-surface-2 hover:text-fg',
              collapsed ? 'justify-center' : 'px-2'
            )}
          >
            {collapsed ? <PanelLeftOpen aria-hidden className="h-4 w-4" /> : <PanelLeftClose aria-hidden className="h-4 w-4" />}
            {!collapsed && <span>Collapse</span>}
          </button>
        </div>
      )}
    </div>
  );
}
