import { useEffect, useRef, useState, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { useLocation } from 'react-router-dom';
import { X } from 'lucide-react';
import { cn } from '../../lib/cn';
import { isBoolean, useLocalStorage } from '../../lib/hooks/useLocalStorage';
import { useFocusTrap } from '../../lib/hooks/useFocusTrap';
import { IconButton } from '../../components/ui';
import { CommandCenter } from '../CommandCenter';
import { Sidebar } from './Sidebar';
import { Topbar } from './Topbar';

function MobileNav({ open, onClose }: { open: boolean; onClose: () => void }) {
  const ref = useRef<HTMLDivElement>(null);
  useFocusTrap(ref, open);
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && onClose();
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);
  if (!open) return null;
  return createPortal(
    <div className="fixed inset-0 z-50 lg:hidden">
      <div aria-hidden className="absolute inset-0 animate-ca-fade bg-canvas/80" onClick={onClose} />
      <div ref={ref} role="dialog" aria-modal="true" aria-label="Navigation" className="relative h-full w-sidebar border-r border-line-strong">
        <Sidebar collapsed={false} onNavigate={onClose} />
        <IconButton label="Close navigation" icon={<X />} size="sm" className="absolute right-2 top-3" onClick={onClose} />
      </div>
    </div>,
    document.body
  );
}

export function AppLayout({ children }: { children: ReactNode }) {
  const [collapsed, setCollapsed] = useLocalStorage('cyberagent-sidebar-collapsed', false, isBoolean);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const { pathname } = useLocation();
  const main = useRef<HTMLElement>(null);

  useEffect(() => {
    setMobileOpen(false);
    main.current?.focus({ preventScroll: true });
    window.scrollTo(0, 0);
  }, [pathname]);

  return (
    <div className="flex min-h-screen bg-canvas text-fg">
      <a
        href="#main"
        className="fixed left-2 top-2 z-[80] -translate-y-20 rounded-sm border border-crimson-bright bg-surface-3 px-3 py-2 font-mono text-xs text-fg focus:translate-y-0"
      >
        Skip to content
      </a>

      <aside
        aria-label="Sidebar"
        className={cn(
          'sticky top-0 hidden h-screen shrink-0 border-r border-line transition-[width] duration-200 ease-out lg:block',
          collapsed ? 'w-sidebar-collapsed' : 'w-sidebar'
        )}
      >
        <Sidebar collapsed={collapsed} onToggleCollapsed={() => setCollapsed((c) => !c)} />
      </aside>
      <MobileNav open={mobileOpen} onClose={() => setMobileOpen(false)} />

      <div className="flex min-w-0 flex-1 flex-col">
        <Topbar onOpenPalette={() => setPaletteOpen(true)} onOpenMobileNav={() => setMobileOpen(true)} />
        <main id="main" ref={main} tabIndex={-1} className="mx-auto w-full max-w-content flex-1 p-4 focus:outline-none md:p-6">
          {children}
        </main>
      </div>

      <CommandCenter open={paletteOpen} onOpenChange={setPaletteOpen} />
    </div>
  );
}
