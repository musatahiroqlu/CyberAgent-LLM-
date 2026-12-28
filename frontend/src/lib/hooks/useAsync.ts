import { useCallback, useEffect, useRef, useState, type DependencyList } from 'react';
import { errorMessage } from '../format';

export interface AsyncState<T> {
  data: T | null;
  error: string | null;
  /** True only for the first load (no data yet). */
  loading: boolean;
  /** True while any request is in flight, including background refreshes. */
  refreshing: boolean;
  reload: () => Promise<void>;
  setData: (updater: T | ((prev: T | null) => T)) => void;
}

/**
 * Runs `fn` on mount and whenever `deps` change. Stale responses are dropped,
 * and a failed refresh keeps showing the last good data.
 */
export function useAsync<T>(fn: () => Promise<T>, deps: DependencyList): AsyncState<T> {
  const [data, setDataState] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(true);
  const seq = useRef(0);
  const fnRef = useRef(fn);
  fnRef.current = fn;

  const run = useCallback(async () => {
    const id = ++seq.current;
    setRefreshing(true);
    try {
      const result = await fnRef.current();
      if (id !== seq.current) return;
      setDataState(result);
      setError(null);
    } catch (e) {
      if (id !== seq.current) return;
      setError(errorMessage(e, 'Request failed'));
    } finally {
      if (id === seq.current) setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    void run();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);

  const setData = useCallback((updater: T | ((prev: T | null) => T)) => {
    setDataState((prev) => (typeof updater === 'function' ? (updater as (p: T | null) => T)(prev) : updater));
  }, []);

  return { data, error, loading: refreshing && data === null && error === null, refreshing, reload: run, setData };
}
