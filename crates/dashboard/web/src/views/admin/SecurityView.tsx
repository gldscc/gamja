import * as React from 'react';
import { ShieldSection } from '@/components/admin/ShieldSection';
import type { AdminViewsSharedProps } from '@/components/admin/types';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { t } from '@/lib/i18n';
import { AuditChainTab } from './security/AuditChainTab';
import { OidcProviderCard } from './security/OidcProviderCard';
import { PkiMtlsTab } from './security/PkiMtlsTab';
import { SamlProviderCard } from './security/SamlProviderCard';
import { ScimProvisioningCard } from './security/ScimProvisioningCard';
import { useExternalAuth } from './security/useExternalAuth';

export function SecurityView({
  snapshot,
  csrfToken,
}: AdminViewsSharedProps) {
  const [tab, setTab] = React.useState<'sso' | 'pki' | 'audit' | 'shield'>('sso');
  const {
    authState,
    setAuthState,
    oidcSecretInput,
    setOidcSecretInput,
    discoveryResult,
    discoveryBusy,
    savingSection,
    rotatedToken,
    rotateBusy,
    copiedKey,
    handleCopy,
    handleTestDiscovery,
    handleSaveSection,
    handleRotateScim,
  } = useExternalAuth(csrfToken);

  return (
    <Tabs value={tab} onValueChange={(v) => setTab(v as 'sso' | 'pki' | 'audit' | 'shield')}>
      <TabsList>
        <TabsTrigger value="sso">External Auth (SSO)</TabsTrigger>
        <TabsTrigger value="pki">PKI & mTLS</TabsTrigger>
        <TabsTrigger value="audit">BLAKE3 Audit</TabsTrigger>
        <TabsTrigger value="shield">{t('shield.tab')}</TabsTrigger>
      </TabsList>

      <TabsContent value="sso" className="space-y-4">
        <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
          <OidcProviderCard
            oidc={authState.oidc}
            secretInput={oidcSecretInput}
            discoveryResult={discoveryResult}
            discoveryBusy={discoveryBusy}
            saving={savingSection === 'oidc'}
            onChange={(updater) =>
              setAuthState((prev) => ({ ...prev, oidc: updater(prev.oidc) }))
            }
            onSecretInputChange={setOidcSecretInput}
            onTestDiscovery={() => void handleTestDiscovery()}
            onSave={() => void handleSaveSection('oidc')}
          />

          <SamlProviderCard
            saml={authState.saml}
            copiedKey={copiedKey}
            saving={savingSection === 'saml'}
            onChange={(updater) =>
              setAuthState((prev) => ({ ...prev, saml: updater(prev.saml) }))
            }
            onCopy={(key, val) => void handleCopy(key, val)}
            onSave={() => void handleSaveSection('saml')}
          />
        </div>

        <ScimProvisioningCard
          scim={authState.scim}
          rotatedToken={rotatedToken}
          rotateBusy={rotateBusy}
          copiedKey={copiedKey}
          saving={savingSection === 'scim'}
          onChange={(updater) =>
            setAuthState((prev) => ({ ...prev, scim: updater(prev.scim) }))
          }
          onCopy={(key, val) => void handleCopy(key, val)}
          onRotate={() => void handleRotateScim()}
          onSave={() => void handleSaveSection('scim')}
        />
      </TabsContent>

      <TabsContent value="pki" className="space-y-4">
        <PkiMtlsTab snapshot={snapshot} />
      </TabsContent>

      <TabsContent value="audit" className="space-y-4">
        <AuditChainTab snapshot={snapshot} />
      </TabsContent>

      <TabsContent value="shield" className="space-y-4">
        <ShieldSection csrfToken={csrfToken} />
      </TabsContent>
    </Tabs>
  );
}
