import { useState } from 'react';
import { Square } from 'lucide-react';
import { api } from '../../services/api';
import { errorMessage, scanCode } from '../../lib/format';
import { Button, Modal, useToast, type ButtonSize } from '../ui';

/** Stop button with a confirmation dialog. Uses POST /scans/{id}/cancel. */
export function StopScanButton({ scanId, onStopped, size = 'sm' }: { scanId: number; onStopped?: () => void; size?: ButtonSize }) {
  const { toast } = useToast();
  const [confirm, setConfirm] = useState(false);
  const [busy, setBusy] = useState(false);

  const stop = async () => {
    setBusy(true);
    try {
      await api.cancelScan(scanId);
      setConfirm(false);
      toast({ title: scanCode(scanId), message: 'Stop requested. The current tool finishes its step first.' });
      onStopped?.();
    } catch (e) {
      toast({ tone: 'error', title: 'Could not stop scan', message: errorMessage(e) });
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <Button size={size} variant="danger" leadingIcon={<Square />} onClick={() => setConfirm(true)}>
        Stop
      </Button>
      <Modal
        open={confirm}
        onClose={() => setConfirm(false)}
        tone="danger"
        size="sm"
        eyebrow={`confirm // ${scanCode(scanId)}`}
        title="Stop this scan?"
        description="Tools that already finished keep their findings. Remaining tools are skipped."
        footer={
          <>
            <Button variant="ghost" onClick={() => setConfirm(false)}>
              Keep running
            </Button>
            <Button variant="primary" loading={busy} onClick={stop}>
              Stop scan
            </Button>
          </>
        }
      >
        <p className="font-mono text-xs text-fg-muted">POST /api/scans/{scanId}/cancel</p>
      </Modal>
    </>
  );
}
