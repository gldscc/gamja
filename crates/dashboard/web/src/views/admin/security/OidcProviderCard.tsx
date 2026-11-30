import { RefreshCw } from 'lucide-react';
import type {
  NormalizedExternalAuthState,
  OidcDiscoveryTestResp,
  OidcPreset,
} from '@/components/admin/types';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';

interface OidcProviderCardProps {
  oidc: NormalizedExternalAuthState['oidc'];
  secretInput: string;
  discoveryResult: OidcDiscoveryTestResp | null;
  discoveryBusy: boolean;
  saving: boolean;
  onChange: (updater: (prev: NormalizedExternalAuthState['oidc']) => NormalizedExternalAuthState['oidc']) => void;
  onSecretInputChange: (value: string) => void;
  onTestDiscovery: () => void;
  onSave: () => void;
}

export function OidcProviderCard({
  oidc,
  secretInput,
  discoveryResult,
  discoveryBusy,
  saving,
  onChange,
  onSecretInputChange,
  onTestDiscovery,
  onSave,
}: OidcProviderCardProps) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>OIDC Identity Provider</CardTitle>
        <div className="flex items-center gap-2">
          <span className="text-xs text-[#595959]">Enable</span>
          <Switch
            checked={oidc.enabled}
            onCheckedChange={(enabled) => onChange((prev) => ({ ...prev, enabled }))}
            aria-label="Enable OIDC"
          />
        </div>
      </CardHeader>
      <CardContent className="space-y-3">
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div className="space-y-1">
            <label className="block text-xs font-medium text-[#595959]">Provider Preset</label>
            <Select
              value={oidc.preset}
              onValueChange={(v) => onChange((prev) => ({ ...prev, preset: v as OidcPreset }))}
            >
              <SelectTrigger aria-label="OIDC provider preset">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="okta">Okta</SelectItem>
                <SelectItem value="google">Google</SelectItem>
                <SelectItem value="entra">Entra ID</SelectItem>
                <SelectItem value="keycloak">Keycloak</SelectItem>
                <SelectItem value="custom">Custom</SelectItem>
              </SelectContent>
            </Select>
          </div>

          <div className="space-y-1">
            <label className="block text-xs font-medium text-[#595959]">Client ID</label>
            <Input
              value={oidc.client_id}
              onChange={(e) => onChange((prev) => ({ ...prev, client_id: e.target.value }))}
              placeholder="gamja-console"
              className="font-mono-gamja"
            />
          </div>
        </div>

        <div className="space-y-1">
          <label className="block text-xs font-medium text-[#595959]">Issuer URL</label>
          <Input
            type="url"
            value={oidc.issuer_url}
            onChange={(e) => onChange((prev) => ({ ...prev, issuer_url: e.target.value }))}
            placeholder="https://idp.example.com/realms/gamja"
            className="font-mono-gamja"
          />
        </div>

        <div className="space-y-1">
          <label className="block text-xs font-medium text-[#595959]">Client Secret</label>
          <Input
            type="password"
            autoComplete="new-password"
            value={secretInput}
            onChange={(e) => onSecretInputChange(e.target.value)}
            placeholder={oidc.client_secret_masked || 'Enter client secret'}
            className="font-mono-gamja"
          />
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div className="space-y-1">
            <label className="block text-xs font-medium text-[#595959]">Admin Claim</label>
            <Input
              value={oidc.admin_claim}
              onChange={(e) => onChange((prev) => ({ ...prev, admin_claim: e.target.value }))}
              placeholder="groups"
              className="font-mono-gamja"
            />
          </div>
          <div className="space-y-1">
            <label className="block text-xs font-medium text-[#595959]">Admin Claim Value</label>
            <Input
              value={oidc.admin_value}
              onChange={(e) => onChange((prev) => ({ ...prev, admin_value: e.target.value }))}
              placeholder="gamja-admins"
              className="font-mono-gamja"
            />
          </div>
        </div>

        {discoveryResult && (
          <div
            className={
              discoveryResult.ok
                ? 'rounded-lg border border-[#bbf7d0] bg-[#f0fdf4] p-2.5 text-xs text-[#166534]'
                : 'rounded-lg border border-[#fecaca] bg-[#fef2f2] p-2.5 text-xs text-[#991b1b]'
            }
          >
            {discoveryResult.ok ? (
              <div className="space-y-0.5 font-mono-gamja">
                <div>Issuer: {discoveryResult.issuer}</div>
                <div>JWKS: {discoveryResult.jwks_uri || '-'}</div>
              </div>
            ) : (
              <div>Discovery error: {discoveryResult.error || 'failed'}</div>
            )}
          </div>
        )}

        <div className="flex flex-wrap items-center justify-end gap-2 pt-1">
          <Button
            variant="secondary"
            size="sm"
            disabled={discoveryBusy}
            onClick={onTestDiscovery}
          >
            <RefreshCw className="h-3.5 w-3.5" />
            <span>{discoveryBusy ? 'Testing...' : 'Test Discovery'}</span>
          </Button>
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
