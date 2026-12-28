import { Fragment } from 'react';
import { Kbd, Modal } from '../components/ui';
import { shortcutGroups } from './shortcuts';

export function ShortcutsDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  return (
    <Modal open={open} onClose={onClose} eyebrow="help // keyboard" title="Keyboard shortcuts" size="lg">
      <div className="grid grid-cols-1 gap-x-8 gap-y-6 md:grid-cols-2">
        {shortcutGroups().map((g) => (
          <section key={g.title} aria-labelledby={`sc-${g.title}`}>
            <h3 id={`sc-${g.title}`} className="label-mono mb-2 border-b border-dashed border-line-strong pb-1.5">
              {g.title}
            </h3>
            <dl className="flex flex-col">
              {g.items.map((s) => (
                <div key={s.label} className="flex items-center justify-between gap-4 py-1.5">
                  <dt className="text-sm text-fg-muted">{s.label}</dt>
                  <dd className="flex shrink-0 items-center gap-1">
                    {s.keys.map((k, i) => (
                      <Fragment key={`${k}-${i}`}>
                        {i > 0 && <span className="font-mono text-label text-fg-subtle">{s.join ?? '+'}</span>}
                        <Kbd>{k}</Kbd>
                      </Fragment>
                    ))}
                  </dd>
                </div>
              ))}
            </dl>
          </section>
        ))}
      </div>
    </Modal>
  );
}
