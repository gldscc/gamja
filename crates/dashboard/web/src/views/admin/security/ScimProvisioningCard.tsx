import { Check, Copy, KeyRound } from 'lucide-react';
import type { NormalizedExternalAuthState } from '@/components/admin/types';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Switch } from '@/components/ui/switch';

interface ScimProvisioningCardProps {
  scim: NormalizedExternalAuthState['scim'];
  rotatedToken: string | null;
  rotateBusy: boolean;
  copiedKey: string | null;
  saving: boolean;
  onChange: (updater: (prev: NormalizedExternalAuthState['scim']) => NormalizedExternalAuthState['scim']) => void;
  onCopy: (key: string, value: string) => void;
  onRotate: () => void;
  onSave: () => void;
}

export function ScimProvisioningCard({
  scim,
  rotatedToken,
  rotateBusy,
  copiedKey,
  saving,
  onChange,
  onCopy,
  onRotate,
  onSave,
}: ScimProvisioningCardProps) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>SCIM 2.0 Directory Provisioning</CardTitle>
        <div className="flex items-center gap-2">
          <span className="text-xs text-[#595959]">Enable</span>
          <Switch
            checked={scim.enabled}
            onCheckedChange={(enabled) => onChange((prev) => ({ ...prev, enabled }))}
            aria-label="Enable SCIM 2.0"
          />
        </div>
      </CardHeader>
      <CardContent className="space-y-3">
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          <div className="space-y-1">
            <label className="block text-xs font-medium text-[#595959]">SCIM Endpoint</label>
            <div className="flex items-center gap-2">
              <Input
                readOnly
                value={scim.scim_endpoint}
                className="bg-[#fafafa] font-mono-gamja"
              />
              <Button
                type="button"
                variant="secondary"
                size="sm"
                onClick={() => onCopy('scim-url', scim.scim_endpoint)}
              >
                {copiedKey === 'scim-url' ? (
                  <Check className="h-3.5 w-3.5" />
                ) : (
                  <Copy className="h-3.5 w-3.5" />
                )}
                <span>Copy</span>
              </Button>
            </div>
          </div>

          <div className="space-y-1">
            <label className="block text-xs font-medium text-[#595959]">Active Bearer Token</label>
            <div className="flex items-center gap-2">
              <Input
                readOnly
                value={scim.token_masked || 'No active token'}
                className="bg-[#fafafa] font-mono-gamja"
              />
              <Button
                type="button"
                variant="secondary"
                size="sm"
                disabled={rotateBusy}
                onClick={onRotate}
              >
                <KeyRound className="h-3.5 w-3.5" />
                <span>{rotateBusy ? 'Rotating...' : 'Rotate Token'}</span>
              </Button>
            </div>
          </div>
        </div>

        {rotatedToken && (
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#fde68a] bg-[#fffbeb] px-3 py-2 text-xs text-[#92400e]">
            <div className="min-w-0 flex-1">
              <div className="font-semibold">One-time SCIM Bearer Token (copy now):</div>
              <div className="truncate font-mono-gamja">{rotatedToken}</div>
            </div>
            <Button
              type="button"
              size="sm"
              variant="secondary"
              onClick={() => onCopy('scim-tok', rotatedToken)}
            >
              {copiedKey === 'scim-tok' ? (
                <Check className="h-3.5 w-3.5" />
              ) : (
                <Copy className="h-3.5 w-3.5" />
              )}
              <span>Copy Token</span>
            </Button>
          </div>
        )}

        <div className="flex justify-end">
          <Button
            variant="primary"
            size="sm"
            disabled={saving}
            onClick={onSave}
          >
            <span>{saving ? 'Saving...' : 'Save'}</span>
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}
