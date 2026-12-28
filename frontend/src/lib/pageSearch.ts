import { useEffect, type RefObject } from 'react';

/**
 * Pages register their main search input here so the global "/" shortcut can focus it.
 * When no page search is mounted, "/" falls back to the command palette.
 */
const stack: RefObject<HTMLInputElement>[] = [];

export function usePageSearch(ref: RefObject<HTMLInputElement>): void {
  useEffect(() => {
    stack.push(ref);
    return () => {
      const i = stack.lastIndexOf(ref);
      if (i >= 0) stack.splice(i, 1);
    };
  }, [ref]);
}

/** Focuses the most recently mounted page search. Returns false when there is none. */
export function focusPageSearch(): boolean {
  for (let i = stack.length - 1; i >= 0; i--) {
    const el = stack[i].current;
    if (el && el.offsetParent !== null) {
      el.focus();
      el.select();
      return true;
    }
  }
  return false;
}
