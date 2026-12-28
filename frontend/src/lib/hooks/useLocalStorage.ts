import { useCallback, useEffect, useState } from 'react';

/** State mirrored to localStorage. `validate` guards against stale or tampered values. */
export function useLocalStorage<T>(
  key: string,
  fallback: T,
  validate: (value: unknown) => value is T
): [T, (next: T | ((prev: T) => T)) => void] {
  const [value, setValue] = useState<T>(() => {
    try {
      const raw = window.localStorage.getItem(key);
      if (raw === null) return fallback;
      const parsed: unknown = JSON.parse(raw);
      return validate(parsed) ? parsed : fallback;
    } catch {
      return fallback;
    }
  });

  useEffect(() => {
    try {
      window.localStorage.setItem(key, JSON.stringify(value));
    } catch {
      // storage full or disabled: keep in-memory value
    }
  }, [key, value]);

  const set = useCallback((next: T | ((prev: T) => T)) => {
    setValue((prev) => (typeof next === 'function' ? (next as (p: T) => T)(prev) : next));
  }, []);

  return [value, set];
}

export const isBoolean = (v: unknown): v is boolean => typeof v === 'boolean';
