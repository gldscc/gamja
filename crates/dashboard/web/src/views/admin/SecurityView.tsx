import * as React from 'react';
import { Check, Copy, KeyRound, RefreshCw, Search, ShieldCheck } from 'lucide-react';
import { ShieldSection } from '@/components/admin/ShieldSection';
import { StatusPill } from '@/components/admin/StatusPill';
import {
  loadExternalAuthState,
  rotateScimToken,
  saveExternalAuthState,
  testOidcDiscovery,
} from '@/components/admin/adminApi';
import type {
  AdminViewsSharedProps,
  NormalizedExternalAuthState,
  OidcDiscoveryTestResp,
  OidcPreset,
} from '@/components/admin/types';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { useToast } from '@/components/shared/ToastProvider';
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
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { ApiError, getAuditLog } from '@/lib/api';
import { number, utcTimestamp } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { AuditEntry } from '@/lib/types';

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

export function SecurityView({
  snapshot,
  csrfToken,
}: AdminViewsSharedProps) {
  const { toast } = useToast();
  const [tab, setTab] = React.useState<'sso' | 'pki' | 'audit' | 'shield'>('sso');

  const [authState, setAuthState] = React.useState<NormalizedExternalAuthState>(INITIAL_AUTH_STATE);
  const [oidcSecretInput, setOidcSecretInput] = React.useState('');
  const [discoveryResult, setDiscoveryResult] = React.useState<OidcDiscoveryTestResp | null>(null);
  const [discoveryBusy, setDiscoveryBusy] = React.useState(false);
  const [savingSection, setSavingSection] = React.useState<'oidc' | 'saml' | 'scim' | null>(null);
  const [rotatedToken, setRotatedToken] = React.useState<string | null>(null);
  const [rotateBusy, setRotateBusy] = React.useState(false);
  const [copiedKey, setCopiedKey] = React.useState<string | null>(null);

  const [peerPage, setPeerPage] = React.useState(1);
  const [peerPageSize, setPeerPageSize] = React.useState(5);
  const [spiffePage, setSpiffePage] = React.useState(1);
  const [spiffePageSize, setSpiffePageSize] = React.useState(10);

  const [auditEntries, setAuditEntries] = React.useState<AuditEntry[]>([]);
  const [auditHeadSeq, setAuditHeadSeq] = React.useState<number>(snapshot.audit_head_seq);
  const [auditHeadHash, setAuditHeadHash] = React.useState<string>(snapshot.audit_head_hash);
  const [auditQuery, setAuditQuery] = React.useState('');
  const [auditOutcome, setAuditOutcome] = React.useState<'all' | 'ok' | 'error'>('all');
  const [auditPage, setAuditPage] = React.useState(1);
  const [auditPageSize, setAuditPageSize] = React.useState(10);

  React.useEffect(() => {
    let active = true;
    void loadExternalAuthState().then(({ state }) => {
      if (active) setAuthState(state);
    });
    return () => {
      active = false;
    };
  }, []);

  React.useEffect(() => {
    let active = true;
    void getAuditLog({ after_seq: 0, limit: 200 })
      .then((rep) => {
        if (!active) return;
        setAuditEntries([...(rep.entries ?? [])].reverse());
        setAuditHeadSeq(rep.head_seq);
        if (rep.head_hash) setAuditHeadHash(rep.head_hash);
      })
      .catch(() => {
        // Keep existing snapshot audit head summary if audit endpoint unavailable.
      });
    return () => {
      active = false;
    };
  }, [snapshot.captured_at_ms]);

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

  const filteredAudit = React.useMemo(() => {
    const q = auditQuery.trim().toLowerCase();
    return auditEntries.filter((entry) => {
      const normalizedOutcome = (entry.outcome ?? '').toLowerCase();
      if (auditOutcome === 'ok' && normalizedOutcome !== 'ok' && normalizedOutcome !== 'success') {
        return false;
      }
      if (auditOutcome === 'error' && (normalizedOutcome === 'ok' || normalizedOutcome === 'success')) {
        return false;
      }
      if (!q) return true;
      return `${entry.actor ?? ''} ${entry.action ?? ''} ${entry.target ?? ''} ${entry.outcome ?? ''} ${entry.detail ?? ''} ${entry.entry_hash ?? ''}`
        .toLowerCase()
        .includes(q);
    });
  }, [auditEntries, auditQuery, auditOutcome]);

  const pagedPeers = paginateSlice(snapshot.controllers, peerPage, peerPageSize);
  const pagedSpiffe = paginateSlice(snapshot.agents, spiffePage, spiffePageSize);
  const pagedAudit = paginateSlice(filteredAudit, auditPage, auditPageSize);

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
          <Card>
            <CardHeader>
              <CardTitle>OIDC Identity Provider</CardTitle>
              <div className="flex items-center gap-2">
                <span className="text-xs text-[#595959]">Enable</span>
                <Switch
                  checked={authState.oidc.enabled}
                  onCheckedChange={(enabled) =>
                    setAuthState((prev) => ({ ...prev, oidc: { ...prev.oidc, enabled } }))
                  }
                  aria-label="Enable OIDC"
                />
              </div>
            </CardHeader>
            <CardContent className="space-y-3">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div className="space-y-1">
                  <label className="block text-xs font-medium text-[#595959]">Provider Preset</label>
                  <Select
                    value={authState.oidc.preset}
                    onValueChange={(v) =>
                      setAuthState((prev) => ({
                        ...prev,
                        oidc: { ...prev.oidc, preset: v as OidcPreset },
                      }))
                    }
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
                    value={authState.oidc.client_id}
                    onChange={(e) =>
                      setAuthState((prev) => ({
                        ...prev,
                        oidc: { ...prev.oidc, client_id: e.target.value },
                      }))
                    }
                    placeholder="gamja-console"
                    className="font-mono-gamja"
                  />
                </div>
              </div>

              <div className="space-y-1">
                <label className="block text-xs font-medium text-[#595959]">Issuer URL</label>
                <Input
                  type="url"
                  value={authState.oidc.issuer_url}
                  onChange={(e) =>
                    setAuthState((prev) => ({
                      ...prev,
                      oidc: { ...prev.oidc, issuer_url: e.target.value },
                    }))
                  }
                  placeholder="https://idp.example.com/realms/gamja"
                  className="font-mono-gamja"
                />
              </div>

              <div className="space-y-1">
                <label className="block text-xs font-medium text-[#595959]">Client Secret</label>
                <Input
                  type="password"
                  autoComplete="new-password"
                  value={oidcSecretInput}
                  onChange={(e) => setOidcSecretInput(e.target.value)}
                  placeholder={authState.oidc.client_secret_masked || 'Enter client secret'}
                  className="font-mono-gamja"
                />
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div className="space-y-1">
                  <label className="block text-xs font-medium text-[#595959]">Admin Claim</label>
                  <Input
                    value={authState.oidc.admin_claim}
                    onChange={(e) =>
                      setAuthState((prev) => ({
                        ...prev,
                        oidc: { ...prev.oidc, admin_claim: e.target.value },
                      }))
                    }
                    placeholder="groups"
                    className="font-mono-gamja"
                  />
                </div>
                <div className="space-y-1">
                  <label className="block text-xs font-medium text-[#595959]">Admin Claim Value</label>
                  <Input
                    value={authState.oidc.admin_value}
                    onChange={(e) =>
                      setAuthState((prev) => ({
                        ...prev,
                        oidc: { ...prev.oidc, admin_value: e.target.value },
                      }))
                    }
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
                  onClick={() => void handleTestDiscovery()}
                >
                  <RefreshCw className="h-3.5 w-3.5" />
                  <span>{discoveryBusy ? 'Testing...' : 'Test Discovery'}</span>
                </Button>
                <Button
                  variant="primary"
                  size="sm"
                  disabled={savingSection === 'oidc'}
                  onClick={() => void handleSaveSection('oidc')}
                >
                  <span>{savingSection === 'oidc' ? 'Saving...' : 'Save'}</span>
                </Button>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>SAML 2.0 Service Provider</CardTitle>
              <div className="flex items-center gap-2">
                <span className="text-xs text-[#595959]">Enable</span>
                <Switch
                  checked={authState.saml.enabled}
                  onCheckedChange={(enabled) =>
                    setAuthState((prev) => ({ ...prev, saml: { ...prev.saml, enabled } }))
                  }
                  aria-label="Enable SAML 2.0"
                />
              </div>
            </CardHeader>
            <CardContent className="space-y-3">
              <div className="space-y-1">
                <label className="block text-xs font-medium text-[#595959]">IdP Metadata URL</label>
                <Input
                  type="url"
                  value={authState.saml.idp_metadata_url}
                  onChange={(e) =>
                    setAuthState((prev) => ({
                      ...prev,
                      saml: { ...prev.saml, idp_metadata_url: e.target.value },
                    }))
                  }
                  placeholder="https://idp.example.com/saml/metadata"
                  className="font-mono-gamja"
                />
              </div>

              <div className="space-y-1">
                <label className="block text-xs font-medium text-[#595959]">IdP Metadata XML</label>
                <textarea
                  rows={4}
                  value={authState.saml.idp_metadata_xml}
                  onChange={(e) =>
                    setAuthState((prev) => ({
                      ...prev,
                      saml: { ...prev.saml, idp_metadata_xml: e.target.value },
                    }))
                  }
                  placeholder="<EntityDescriptor ...>"
                  spellCheck={false}
                  className="w-full rounded-lg border border-[#e7e7e7] bg-[#ffffff] px-3 py-2 font-mono-gamja text-xs text-[#161616] placeholder:text-[#666666] transition-gamja-fast focus:border-[#161616] focus:outline-none"
                />
              </div>

              <div className="space-y-1">
                <label className="block text-xs font-medium text-[#595959]">SP Entity ID</label>
                <Input
                  value={authState.saml.sp_entity_id}
                  onChange={(e) =>
                    setAuthState((prev) => ({
                      ...prev,
                      saml: { ...prev.saml, sp_entity_id: e.target.value },
                    }))
                  }
                  placeholder="https://console.example.com/auth/saml/metadata"
                  className="font-mono-gamja"
                />
              </div>

              <div className="space-y-1">
                <label className="block text-xs font-medium text-[#595959]">ACS URL</label>
                <div className="flex items-center gap-2">
                  <Input
                    readOnly
                    value={authState.saml.acs_url}
                    className="bg-[#fafafa] font-mono-gamja"
                  />
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    onClick={() => void handleCopy('acs', authState.saml.acs_url)}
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
                  disabled={savingSection === 'saml'}
                  onClick={() => void handleSaveSection('saml')}
                >
                  <span>{savingSection === 'saml' ? 'Saving...' : 'Save'}</span>
                </Button>
              </div>
            </CardContent>
          </Card>
        </div>

        <Card>
          <CardHeader>
            <CardTitle>SCIM 2.0 Directory Provisioning</CardTitle>
            <div className="flex items-center gap-2">
              <span className="text-xs text-[#595959]">Enable</span>
              <Switch
                checked={authState.scim.enabled}
                onCheckedChange={(enabled) =>
                  setAuthState((prev) => ({ ...prev, scim: { ...prev.scim, enabled } }))
                }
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
                    value={authState.scim.scim_endpoint}
                    className="bg-[#fafafa] font-mono-gamja"
                  />
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    onClick={() => void handleCopy('scim-url', authState.scim.scim_endpoint)}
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
                    value={authState.scim.token_masked || 'No active token'}
                    className="bg-[#fafafa] font-mono-gamja"
                  />
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    disabled={rotateBusy}
                    onClick={() => void handleRotateScim()}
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
                  onClick={() => void handleCopy('scim-tok', rotatedToken)}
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
                disabled={savingSection === 'scim'}
                onClick={() => void handleSaveSection('scim')}
              >
                <span>{savingSection === 'scim' ? 'Saving...' : 'Save'}</span>
              </Button>
            </div>
          </CardContent>
        </Card>
      </TabsContent>

      <TabsContent value="pki" className="space-y-4">
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
          <Card>
            <CardContent className="p-4">
              <div className="text-xs text-[#595959]">P-256 CA SHA-256 Pin</div>
              <div className="mt-1 truncate font-mono-gamja text-sm font-semibold text-[#161616]">
                {snapshot.ca_sha256_pin || '-'}
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-4">
              <div className="text-xs text-[#595959]">Issued mTLS Certs</div>
              <div className="mt-1 font-mono-gamja text-xl font-semibold tabular-nums text-[#161616]">
                {number(snapshot.issued_certs_count)}
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-4">
              <div className="text-xs text-[#595959]">Active Join Tokens</div>
              <div className="mt-1 font-mono-gamja text-xl font-semibold tabular-nums text-[#161616]">
                {number(snapshot.active_join_tokens)}
              </div>
            </CardContent>
          </Card>
        </div>

        <Card>
          <CardHeader>
            <CardTitle>Controller Quorum & mTLS Peers</CardTitle>
          </CardHeader>
          <div className="overflow-hidden">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Node ID</TableHead>
                  <TableHead>Endpoint</TableHead>
                  <TableHead>Role</TableHead>
                  <TableHead>Durable Order</TableHead>
                  <TableHead>Status</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {pagedPeers.rows.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={5} className="py-6 text-center text-xs text-[#666666]">
                      No controller peers reported.
                    </TableCell>
                  </TableRow>
                ) : (
                  pagedPeers.rows.map((peer) => (
                    <TableRow key={peer.node_id}>
                      <TableCell className="font-mono-gamja font-medium">{peer.node_id}</TableCell>
                      <TableCell className="font-mono-gamja text-xs">{peer.addr}</TableCell>
                      <TableCell className="font-mono-gamja text-xs">
                        {peer.is_leader ? 'Leader' : 'Follower'}
                      </TableCell>
                      <TableCell className="font-mono-gamja tabular-nums">
                        {number(peer.durable_order)}
                      </TableCell>
                      <TableCell>
                        <StatusPill state={peer.reachable ? 'ready' : 'unreachable'} />
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
            <PaginationBar
              total={snapshot.controllers.length}
              page={pagedPeers.window.page}
              pageSize={peerPageSize}
              onPageChange={setPeerPage}
              onPageSizeChange={setPeerPageSize}
              ariaLabel="Controller mTLS peers pagination"
            />
          </div>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>SPIFFE Workload Identities & Node Cert Status</CardTitle>
          </CardHeader>
          <div className="overflow-hidden">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Node</TableHead>
                  <TableHead>SPIFFE Identity</TableHead>
                  <TableHead>Role</TableHead>
                  <TableHead>Last Heartbeat</TableHead>
                  <TableHead>State</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {pagedSpiffe.rows.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={5} className="py-6 text-center text-xs text-[#666666]">
                      No node identities registered.
                    </TableCell>
                  </TableRow>
                ) : (
                  pagedSpiffe.rows.map((agent) => (
                    <TableRow key={agent.node_id}>
                      <TableCell className="font-mono-gamja font-medium">{agent.node_id}</TableCell>
                      <TableCell className="font-mono-gamja text-xs">
                        spiffe://gamja.cluster/{agent.role || 'agent'}/{agent.node_id}
                      </TableCell>
                      <TableCell className="font-mono-gamja text-xs">{agent.role}</TableCell>
                      <TableCell className="font-mono-gamja text-xs">
                        {utcTimestamp(agent.last_heartbeat_ms)}
                      </TableCell>
                      <TableCell>
                        <StatusPill state={agent.node_state} />
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
            <PaginationBar
              total={snapshot.agents.length}
              page={pagedSpiffe.window.page}
              pageSize={spiffePageSize}
              onPageChange={setSpiffePage}
              onPageSizeChange={setSpiffePageSize}
              ariaLabel="SPIFFE identities pagination"
            />
          </div>
        </Card>
      </TabsContent>

      <TabsContent value="audit" className="space-y-4">
        <Card>
          <CardHeader className="flex-wrap">
            <div className="flex items-center gap-2.5">
              <ShieldCheck className="h-4 w-4 text-[#0f766e]" />
              <CardTitle>BLAKE3 Tamper-Evident Audit Chain</CardTitle>
              <span className="font-mono-gamja text-xs text-[#595959]">
                Head #{number(auditHeadSeq)} · {auditHeadHash ? `${auditHeadHash.slice(0, 16)}...` : '-'}
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <div className="relative w-52">
                <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-[#666666]" />
                <Input
                  value={auditQuery}
                  onChange={(e) => {
                    setAuditQuery(e.target.value);
                    setAuditPage(1);
                  }}
                  placeholder="Filter audit log..."
                  className="pl-8"
                  aria-label="Filter audit log"
                />
              </div>

              <Select
                value={auditOutcome}
                onValueChange={(v) => {
                  setAuditOutcome(v as 'all' | 'ok' | 'error');
                  setAuditPage(1);
                }}
              >
                <SelectTrigger className="w-[140px]" aria-label="Audit outcome filter">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All Outcomes</SelectItem>
                  <SelectItem value="ok">OK</SelectItem>
                  <SelectItem value="error">Error</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </CardHeader>

          <div className="overflow-hidden">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Seq</TableHead>
                  <TableHead>Timestamp</TableHead>
                  <TableHead>Actor</TableHead>
                  <TableHead>Action</TableHead>
                  <TableHead>Target</TableHead>
                  <TableHead>Outcome</TableHead>
                  <TableHead>Entry Hash</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {pagedAudit.rows.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={7} className="py-8 text-center text-xs text-[#666666]">
                      No audit entries match the current filter.
                    </TableCell>
                  </TableRow>
                ) : (
                  pagedAudit.rows.map((entry) => (
                    <TableRow key={entry.seq}>
                      <TableCell className="font-mono-gamja tabular-nums">#{entry.seq}</TableCell>
                      <TableCell className="font-mono-gamja text-xs">
                        {utcTimestamp(entry.timestamp_ms)}
                      </TableCell>
                      <TableCell className="font-mono-gamja text-xs">
                        {entry.actor ?? '-'} ({entry.actor_role ?? '-'})
                      </TableCell>
                      <TableCell className="font-mono-gamja text-xs">{entry.action ?? '-'}</TableCell>
                      <TableCell className="font-mono-gamja text-xs">{entry.target ?? '-'}</TableCell>
                      <TableCell>
                        <StatusPill state={(entry.outcome ?? '').toLowerCase()} />
                      </TableCell>
                      <TableCell className="font-mono-gamja text-xs text-[#595959]">
                        {entry.entry_hash ? `${entry.entry_hash.slice(0, 16)}...` : '-'}
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
            <PaginationBar
              total={filteredAudit.length}
              page={pagedAudit.window.page}
              pageSize={auditPageSize}
              onPageChange={setAuditPage}
              onPageSizeChange={setAuditPageSize}
              ariaLabel="Audit log pagination"
            />
          </div>
        </Card>
      </TabsContent>

      <TabsContent value="shield" className="space-y-4">
        <ShieldSection csrfToken={csrfToken} />
      </TabsContent>
    </Tabs>
  );
}
