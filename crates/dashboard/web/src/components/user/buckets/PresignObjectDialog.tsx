import * as React from 'react';
import { Copy } from 'lucide-react';
import { useToast } from '@/components/shared/ToastProvider';
import { Button } from '@/components/ui/button';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { useCopyToClipboard } from '@/hooks/useCopyToClipboard';
import { ApiError, presignUserObject } from '@/lib/api';
import { t } from '@/lib/i18n';
import type { BucketObject, Locale, PresignObjectResponse } from '@/lib/types';

export interface PresignObjectDialogProps {
  selectedBucket: string;
  csrfToken: string;
  locale: Locale;
  target: BucketObject | null;
  onTargetChange: (obj: BucketObject | null) => void;
}

export function PresignObjectDialog({
  selectedBucket,
  csrfToken,
  locale,
  target,
  onTargetChange,
}: PresignObjectDialogProps) {
  const { toast } = useToast();
  const { copy } = useCopyToClipboard();
  const [method, setMethod] = React.useState<'GET' | 'PUT'>('GET');
  const [ttlSecs, setTtlSecs] = React.useState('3600');
  const [result, setResult] = React.useState<PresignObjectResponse | null>(null);
  const [busy, setBusy] = React.useState(false);

  React.useEffect(() => {
    if (target) {
      setMethod('GET');
      setTtlSecs('3600');
      setResult(null);
    }
  }, [target]);

  async function handlePresignObject(event: React.FormEvent) {
    event.preventDefault();
    if (!target || busy) return;
    setBusy(true);
    try {
      const ttl = Math.min(604800, Math.max(60, Number(ttlSecs) || 3600));
      const res = await presignUserObject(
        {
          bucket: selectedBucket,
          key: target.key,
          method,
          expires_secs: ttl,
        },
        csrfToken,
      );
      setResult(res);
      toast('Presigned URL generated.', 'success');
    } catch (err) {
      toast(
        err instanceof ApiError
          ? `Presign unavailable (${err.status}).`
          : 'Failed to generate presigned URL.',
        'error',
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog
      open={Boolean(target)}
      onOpenChange={(open) => {
        if (!open) {
          onTargetChange(null);
          setResult(null);
        }
      }}
    >
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t('user.presign', undefined, locale)}</DialogTitle>
          <DialogDescription>{target?.key}</DialogDescription>
        </DialogHeader>
        <form onSubmit={handlePresignObject} className="space-y-3">
          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1">
              <label className="block text-xs font-medium text-[#161616]">Method</label>
              <Select
                value={method}
                onValueChange={(v) => setMethod(v === 'PUT' ? 'PUT' : 'GET')}
              >
                <SelectTrigger aria-label="Presign HTTP method">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="GET">GET (Download)</SelectItem>
                  <SelectItem value="PUT">PUT (Upload)</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1">
              <label className="block text-xs font-medium text-[#161616]">TTL (seconds)</label>
              <Input
                type="number"
                min={60}
                max={604800}
                value={ttlSecs}
                onChange={(e) => setTtlSecs(e.target.value)}
                className="font-mono-gamja tabular-nums"
              />
            </div>
          </div>

          {result && (
            <div className="space-y-2 rounded-lg border border-[#e7e7e7] bg-[#fafafa] p-3">
              <div className="flex items-center justify-between">
                <span className="text-[11px] font-medium text-[#595959]">
                  {result.method} URL
                </span>
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  onClick={() =>
                    void copy(result.url, {
                      onSuccess: () => toast('Presigned URL copied.', 'success'),
                    })
                  }
                >
                  <Copy className="h-3.5 w-3.5" />
                  <span>Copy URL</span>
                </Button>
              </div>
              <pre className="max-h-28 overflow-auto break-all whitespace-pre-wrap font-mono-gamja text-[11px] text-[#161616]">
                {result.url}
              </pre>
            </div>
          )}

          <DialogFooter>
            <Button variant="secondary" onClick={() => onTargetChange(null)}>
              {t('op.cancel', undefined, locale)}
            </Button>
            <Button type="submit" variant="primary" disabled={busy}>
              {busy ? 'Generating...' : 'Generate URL'}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
