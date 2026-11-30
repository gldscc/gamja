import { Check, Copy } from 'lucide-react';
import type { NormalizedExternalAuthState } from '@/components/admin/types';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Switch } from '@/components/ui/switch';

interface SamlProviderCardProps {
  saml: NormalizedExternalAuthState['saml'];
  copiedKey: string | null;
  saving: boolean;
  onChange: (updater: (prev: NormalizedExternalAuthState['saml']) => NormalizedExternalAuthState['saml']) => void;
  onCopy: (key: string, value: string) => void;
  onSave: () => void;
}

export function SamlProviderCard({
  saml,
  copiedKey,
  saving,
  onChange,
  onCopy,
  onSave,
}: SamlProviderCardProps) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>SAML 2.0 Service Provider</CardTitle>
        <div className="flex items-center gap-2">
          <span className="text-xs text-[#595959]">Enable</span>
          <Switch
            checked={saml.enabled}
            onCheckedChange={(enabled) => onChange((prev) => ({ ...prev, enabled }))}
            aria-label="Enable SAML 2.0"
          />
        </div>
      </CardHeader>
      <CardContent className="space-y-3">
        <div className="space-y-1">
          <label className="block text-xs font-medium text-[#595959]">IdP Metadata URL</label>
          <Input
            type="url"
            value={saml.idp_metadata_url}
            onChange={(e) => onChange((prev) => ({ ...prev, idp_metadata_url: e.target.value }))}
            placeholder="https://idp.example.com/saml/metadata"
            className="font-mono-gamja"
          />
        </div>

        <div className="space-y-1">
          <label className="block text-xs font-medium text-[#595959]">IdP Metadata XML</label>
          <textarea
            rows={4}
            value={saml.idp_metadata_xml}
            onChange={(e) => onChange((prev) => ({ ...prev, idp_metadata_xml: e.target.value }))}
            placeholder="<EntityDescriptor ...>"
            spellCheck={false}
            className="w-full rounded-lg border border-[#e7e7e7] bg-[#ffffff] px-3 py-2 font-mono-gamja text-xs text-[#161616] placeholder:text-[#666666] transition-gamja-fast focus:border-[#161616] focus:outline-none"
          />
        </div>

        <div className="space-y-1">
          <label className="block text-xs font-medium text-[#595959]">SP Entity ID</label>
          <Input
            value={saml.sp_entity_id}
            onChange={(e) => onChange((prev) => ({ ...prev, sp_entity_id: e.target.value }))}
            placeholder="https://console.example.com/auth/saml/metadata"
            className="font-mono-gamja"
          />
        </div>

        <div className="space-y-1">
          <label className="block text-xs font-medium text-[#595959]">ACS URL</label>
          <div className="flex items-center gap-2">
            <Input
              readOnly
              value={saml.acs_url}
              className="bg-[#fafafa] font-mono-gamja"
            />
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={() => onCopy('acs', saml.acs_url)}
            >
              {copiedKey === 'acs' ? (
                <Check className="h-3.5 w-3.5" />
              ) : (
                <Copy className="h-3.5 w-3.5" />
              )}
              <span>Copy</span>
            </Button>
          </div>
        </div>

        <div className="flex justify-end pt-1">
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
