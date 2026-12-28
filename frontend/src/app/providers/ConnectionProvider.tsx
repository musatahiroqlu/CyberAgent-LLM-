import { createContext, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { api, createScanWebSocket } from '../../services/api';
import type { OllamaStatus } from '../../types';

export type LinkState = 'up' | 'degraded' | 'down' | 'unknown';

interface ConnectionContextValue {
  backend: LinkState;
  ollama: LinkState;
  ws: LinkState;
  ollamaStatus: OllamaStatus | null;
  activeScanId: number | null;
  lastChecked: Date | null;
  refresh: () => void;
}

const ConnectionContext = createContext<ConnectionContextValue | null>(null);

const POLL_MS = 10_000;
const WS_MAX_BACKOFF = 30_000;

/**
 * Health of the three links the console depends on.
 * Uses the existing endpoints (/api/models/status, /api/dashboard) and the existing
 * global socket (/ws/scans); it only listens and never sends.
 */
export function ConnectionProvider({ children }: { children: ReactNode }) {
  const [backend, setBackend] = useState<LinkState>('unknown');
  const [ollamaStatus, setOllamaStatus] = useState<OllamaStatus | null>(null);
  const [ws, setWs] = useState<LinkState>('unknown');
  const [activeScanId, setActiveScanId] = useState<number | null>(null);
  const [lastChecked, setLastChecked] = useState<Date | null>(null);
  const [tick, setTick] = useState(0);

  useEffect(() => {
    let alive = true;
    const poll = async () => {
      try {
        const [o, d] = await Promise.all([api.getOllamaStatus(), api.getDashboard()]);
        if (!alive) return;
        setBackend('up');
        setOllamaStatus(o);
        setActiveScanId(d.active_scan_id);
      } catch {
        if (!alive) return;
        setBackend('down');
        setOllamaStatus(null);
      } finally {
        if (alive) setLastChecked(new Date());
      }
    };
    poll();
    const t = window.setInterval(poll, POLL_MS);
    return () => {
      alive = false;
      window.clearInterval(t);
    };
  }, [tick]);

  const socket = useRef<WebSocket | null>(null);
  useEffect(() => {
    let closed = false;
    let backoff = 1000;
    let timer: number | undefined;

    const connect = () => {
      if (closed) return;
      let s: WebSocket;
      try {
        s = createScanWebSocket();
      } catch {
        setWs('down');
        return;
      }
      socket.current = s;
      s.onopen = () => {
        backoff = 1000;
        setWs('up');
      };
      s.onclose = () => {
        setWs('down');
        if (closed) return;
        timer = window.setTimeout(connect, backoff);
        backoff = Math.min(backoff * 2, WS_MAX_BACKOFF);
      };
      s.onerror = () => s.close();
      // Scan lifecycle events refresh the active-scan indicator now instead of at the next poll.
      s.onmessage = (evt: MessageEvent<string>) => {
        try {
          const msg = JSON.parse(evt.data) as { type?: unknown };
          if (msg.type === 'scan_started' || msg.type === 'scan_finished' || msg.type === 'scan_status') setTick((n) => n + 1);
        } catch {
          // ignore non-JSON frames
        }
      };
    };
    connect();
    return () => {
      closed = true;
      window.clearTimeout(timer);
      socket.current?.close();
    };
  }, []);

  const ollama: LinkState =
    ollamaStatus === null ? (backend === 'down' ? 'down' : 'unknown') : !ollamaStatus.connected ? 'down' : ollamaStatus.model_available ? 'up' : 'degraded';

  const value = useMemo(
    () => ({ backend, ollama, ws, ollamaStatus, activeScanId, lastChecked, refresh: () => setTick((n) => n + 1) }),
    [backend, ollama, ws, ollamaStatus, activeScanId, lastChecked]
  );

  return <ConnectionContext.Provider value={value}>{children}</ConnectionContext.Provider>;
}

export function useConnection(): ConnectionContextValue {
  const ctx = useContext(ConnectionContext);
  if (!ctx) throw new Error('useConnection must be used inside <ConnectionProvider>');
  return ctx;
}
