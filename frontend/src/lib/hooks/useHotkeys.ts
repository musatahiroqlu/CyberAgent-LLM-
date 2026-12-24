import { useEffect, useRef } from 'react';

export interface Hotkey {
  /**
   * Combo such as "mod+k", "shift+/", "escape", or a two-key sequence "g d".
   * "mod" is Ctrl on Windows/Linux and Cmd on macOS.
   */
  combo: string;
  handler: (e: KeyboardEvent) => void;
  /** Fire even while focus is in an input or textarea. */
  allowInInputs?: boolean;
}

const SEQUENCE_TIMEOUT = 900;

function isTypingTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName;
  return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || target.isContentEditable;
}

function normaliseKey(key: string): string {
  const k = key.toLowerCase();
  if (k === 'esc') return 'escape';
  return k;
}

function matchesChord(chord: string, e: KeyboardEvent): boolean {
  const parts = chord.split('+').map(normaliseKey);
  const key = parts[parts.length - 1];
  const wantMod = parts.includes('mod');
  const wantShift = parts.includes('shift');
  const wantAlt = parts.includes('alt');
  const hasMod = e.ctrlKey || e.metaKey;
  if (wantMod !== hasMod) return false;
  if (wantAlt !== e.altKey) return false;
  // "?" already implies shift on most layouts; only enforce shift when asked for with a non-symbol key.
  if (wantShift && !e.shiftKey) return false;
  return normaliseKey(e.key) === key;
}

/** Global keyboard shortcuts with support for "g d" style sequences. */
export function useHotkeys(hotkeys: Hotkey[], enabled = true): void {
  const ref = useRef(hotkeys);
  ref.current = hotkeys;
  const pending = useRef<{ key: string; at: number } | null>(null);

  useEffect(() => {
    if (!enabled) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.defaultPrevented || e.repeat) return;
      const typing = isTypingTarget(e.target);
      const now = Date.now();
      const prev = pending.current && now - pending.current.at < SEQUENCE_TIMEOUT ? pending.current.key : null;

      for (const hk of ref.current) {
        if (typing && !hk.allowInInputs) continue;
        const steps = hk.combo.trim().split(/\s+/);
        if (steps.length === 2) {
          if (prev === normaliseKey(steps[0]) && matchesChord(steps[1], e)) {
            e.preventDefault();
            pending.current = null;
            hk.handler(e);
            return;
          }
        } else if (matchesChord(steps[0], e)) {
          e.preventDefault();
          pending.current = null;
          hk.handler(e);
          return;
        }
      }

      if (!typing && !e.ctrlKey && !e.metaKey && !e.altKey && e.key.length === 1) {
        pending.current = { key: normaliseKey(e.key), at: now };
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [enabled]);
}

export const isMac = typeof navigator !== 'undefined' && /mac|iphone|ipad/i.test(navigator.platform);
export const MOD_LABEL = isMac ? '⌘' : 'Ctrl';
