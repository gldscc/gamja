import * as React from 'react';
import {
  loadExternalAuthState,
  rotateScimToken,
  saveExternalAuthState,
  testOidcDiscovery,
} from '@/components/admin/adminApi';
import type {
  NormalizedExternalAuthState,
  OidcDiscoveryTestResp,
} from '@/components/admin/types';
import { useToast } from '@/components/shared/ToastProvider';
import { ApiError } from '@/lib/api';

const INITIAL_AUTH_STATE: NormalizedExternalAuthState = {
  oidc: {
    enabled: false,
    preset: 'custom',
    issuer_url: '',
    client_id: '',
    client_secret_masked: null,
    admin_claim: 'groups',
    admin_value: '',
  },
  saml: {
    enabled: false,
    idp_metadata_url: '',
    idp_metadata_xml: '',
    sp_entity_id: '',
    acs_url: '/auth/saml/acs',
  },
  scim: {
    enabled: false,
    token_masked: null,
    scim_endpoint: '/scim/v2',
  },
  updated_at_ms: 0,
};

export function useExternalAuth(csrfToken: string) {
  const { toast } = useToast();
  const [authState, setAuthState] = React.useState<NormalizedExternalAuthState>(INITIAL_AUTH_STATE);
  const [oidcSecretInput, setOidcSecretInput] = React.useState('');
  const [discoveryResult, setDiscoveryResult] = React.useState<OidcDiscoveryTestResp | null>(null);
  const [discoveryBusy, setDiscoveryBusy] = React.useState(false);
  const [savingSection, setSavingSection] = React.useState<'oidc' | 'saml' | 'scim' | null>(null);
  const [rotatedToken, setRotatedToken] = React.useState<string | null>(null);
  const [rotateBusy, setRotateBusy] = React.useState(false);
  const [copiedKey, setCopiedKey] = React.useState<string | null>(null);

  React.useEffect(() => {
    let active = true;
    void loadExternalAuthState().then(({ state }) => {
      if (active) setAuthState(state);
    });
    return () => {
      active = false;
    };
  }, []);

  async function handleCopy(key: string, value: string) {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      toast('Copied to clipboard', 'success');
      setTimeout(() => setCopiedKey((cur) => (cur === key ? null : cur)), 1500);
    } catch {
      toast('Clipboard unavailable', 'error');
    }
  }

  async function handleTestDiscovery() {
    if (!authState.oidc.issuer_url.trim()) {
      toast('Enter an Issuer URL before testing discovery', 'warning');
      return;
    }
    setDiscoveryBusy(true);
    setDiscoveryResult(null);
    try {
      const resp = await testOidcDiscovery(authState.oidc.issuer_url, csrfToken);
      setDiscoveryResult(resp);
      toast(
        resp.ok ? 'OIDC discovery verified' : `Discovery failed: ${resp.error || 'unknown error'}`,
        resp.ok ? 'success' : 'error',
      );
    } catch (err) {
      setDiscoveryResult({
        ok: false,
        error: err instanceof ApiError ? `HTTP ${err.status}` : 'Discovery request failed',
      });
      toast('OIDC discovery request failed', 'error');
    } finally {
      setDiscoveryBusy(false);
    }
  }

  async function handleSaveSection(section: 'oidc' | 'saml' | 'scim') {
    setSavingSection(section);
    try {
      const updated = await saveExternalAuthState(
        section,
        authState,
        section === 'oidc' ? oidcSecretInput : '',
        csrfToken,
      );
      setAuthState(updated);
      if (section === 'oidc') setOidcSecretInput('');
      toast(`Saved ${section.toUpperCase()} configuration`, 'success');
    } catch (err) {
      toast(
        err instanceof ApiError ? `Save failed (${err.status})` : `Failed to save ${section.toUpperCase()}`,
        'error',
      );
    } finally {
      setSavingSection(null);
    }
  }

  async function handleRotateScim() {
    setRotateBusy(true);
    try {
      const resp = await rotateScimToken(csrfToken);
      setRotatedToken(resp.token);
      setAuthState((prev) => ({
        ...prev,
        scim: { ...prev.scim, token_masked: resp.token_masked },
      }));
      toast('Rotated SCIM bearer token', 'success');
    } catch (err) {
      toast(err instanceof ApiError ? `Rotate failed (${err.status})` : 'Token rotation failed', 'error');
    } finally {
      setRotateBusy(false);
    }
  }

  return {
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
  };
}
