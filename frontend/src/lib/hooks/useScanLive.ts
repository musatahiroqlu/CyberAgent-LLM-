import { useCallback, useEffect, useRef, useState } from 'react';
import { api, createScanWebSocket } from '../../services/api';
import type { Scan } from '../../types';
import type { TerminalLine } from '../../components/ui/Terminal';
import { classifyLogLine } from '../../components/ui/Terminal';
import { errorMessage } from '../format';
import { isScanFinished } from '../scanPipeline';

interface WsEvent {
  type?: unknown;
  tool_name?: unknown;
  line?: unknown;
}

export interface ScanLive {
  scan: Scan | null;
  error: string | null;
  /** Live log lines from the socket, seeded with stored task output. */
  lines: TerminalLine[];
  socket: 'connecting' | 'open' | 'closed';
  reload: () => Promise<void>;
  /** Bumps whenever the backend reports a new finding or a task change. */
  findingsVersion: number;
}

function seedLines(scan: Scan, tail: number): TerminalLine[] {
  const lines = scan.tasks
    .filter((t) => t.log_output)
    .flatMap((t) =>
      t.log_output
        .split('\n')
        .filter((l) => l.trim())
        .map((text, i) => ({ id: `seed-${t.id}-${i}`, text, source: t.tool_name, level: classifyLogLine(text) }))
    );
  return lines.slice(-tail);
}

/**
 * Loads a scan, polls it while it runs and follows /ws/scans/{id}
 * (events: log, task_update, scan_status, finding_discovered). Listens only.
 */
export function useScanLive(scanId: number, { tail = 500, pollMs = 4000, onFinished }: { tail?: number; pollMs?: number; onFinished?: () => void } = {}): ScanLive {
  const [scan, setScan] = useState<Scan | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [lines, setLines] = useState<TerminalLine[]>([]);
  const [socket, setSocket] = useState<ScanLive['socket']>('connecting');
  const [findingsVersion, setFindingsVersion] = useState(0);
  const seq = useRef(0);
  const gotLive = useRef(false);
  const finished = useRef(false);
  const onFinishedRef = useRef(onFinished);
  onFinishedRef.current = onFinished;

  const reload = useCallback(async () => {
    try {
      const s = await api.getScan(scanId);
      setScan(s);
      setError(null);
      if (!gotLive.current) setLines(seedLines(s, tail));
      if (isScanFinished(s) && !finished.current) {
        finished.current = true;
        onFinishedRef.current?.();
      }
    } catch (e) {
      setError(errorMessage(e));
    }
  }, [scanId, tail]);

  useEffect(() => {
    setScan(null);
    setLines([]);
    gotLive.current = false;
    finished.current = false;
    void reload();
    const poll = window.setInterval(() => {
      if (!finished.current) void reload();
    }, pollMs);

    let ws: WebSocket | null = null;
    try {
      ws = createScanWebSocket(scanId);
      setSocket('connecting');
      ws.onopen = () => setSocket('open');
      ws.onclose = () => setSocket('closed');
      ws.onmessage = (evt: MessageEvent<string>) => {
        let msg: WsEvent;
        try {
          msg = JSON.parse(evt.data) as WsEvent;
        } catch {
          return;
        }
        if (msg.type === 'log' && typeof msg.line === 'string') {
          const text = msg.line;
          const source = typeof msg.tool_name === 'string' ? msg.tool_name : undefined;
          seq.current += 1;
          const id = `live-${seq.current}`;
          gotLive.current = true;
          setLines((prev) => [...prev.slice(-(tail - 1)), { id, text, source, level: classifyLogLine(text) }]);
        } else if (msg.type === 'finding_discovered') {
          setFindingsVersion((v) => v + 1);
        } else if (msg.type === 'task_update' || msg.type === 'scan_status') {
          setFindingsVersion((v) => v + 1);
          void reload();
        }
      };
    } catch {
      setSocket('closed');
    }
    return () => {
      window.clearInterval(poll);
      ws?.close();
    };
  }, [scanId, pollMs, tail, reload]);

  return { scan, error, lines, socket, reload, findingsVersion };
}
