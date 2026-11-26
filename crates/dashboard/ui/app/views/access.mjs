import { badge, icon, escapeHtml as e } from '../format.mjs';
import { pageWindow, pagination, pagedSurface } from '../controls/pagination.mjs';
import { t } from '../i18n.mjs';
import {
  detailPaneItem,
  foldPanel,
  keyValueList,
  masterDetail,
  masterRow,
  masterToolbar,
  pagedTable,
} from './primitives.mjs';

const TIER_KEYS = {
  full_admin: 'tier.full_admin',
  scoped_admin: 'tier.scoped_admin',
  scoped_editor: 'tier.scoped_editor',
  read_only: 'tier.read_only',
  restricted: 'tier.restricted',
};

function parseCsvRows(csv = '') {
  const grants = [];
  const rules = [];
  for (const rawLine of String(csv).split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const cols = line.split(',').map((s) => s.trim().replace(/^"|"$/g, ''));
    if (cols[0] === 'g' && cols.length === 3) {
      grants.push({ from: cols[1], to: cols[2] });
    } else if (cols[0] === 'p' && cols.length === 6) {
      rules.push({
        subject: cols[1],
        resource: cols[2],
        action: cols[3],
        object: cols[4],
        effect: cols[5],
      });
    }
  }
  return { grants, rules };
}

export function access(
  _snapshot,
  {
    authStatus,
    session,
    rbacPolicy,
    rbacDraft,
    rbacFeedback,
    rbacQuery = '',
    rbacEffect = '',
    rbacRulePage = 1,
    directory,
    issuedScimToken,
    scimQuery = '',
    scimStatus = '',
    scimUserPage = 1,
    scimGroupPage = 1,
    scimTokenPage = 1,
    selectedScimUser = null,
  } = {},
) {
  const a = authStatus || {};
  const local = a.local_admin_initialized && !a.local_admin_disabled;
  const expires = session?.expires_at
    ? new Date(session.expires_at * 1000).toISOString().replace('T', ' ').replace('.000Z', ' UTC')
    : '—';

  const dir = directory || {};
  const users = dir.users || [];
  const groups = dir.groups || [];
  const tokens = dir.tokens || [];
  const scimActive = a.scim_configured || dir.scim_enabled;
  const sQuery = String(scimQuery).trim().toLowerCase();
  const filteredUsers = users.filter((u) => {
    if (scimStatus === 'active' && !u.active) return false;
    if (scimStatus === 'suspended' && u.active) return false;
    return (
      !sQuery ||
      `${u.display_name || ''} ${u.user_name || ''} ${u.email || ''}`.toLowerCase().includes(sQuery)
    );
  });
  const scimP = pageWindow(filteredUsers.length, scimUserPage, 6);
  const pagedUsers = filteredUsers.slice(scimP.start, scimP.end);
  const activeScimId = pagedUsers.some((u) => u.id === selectedScimUser)
    ? selectedScimUser
    : pagedUsers[0]?.id || '';

  const settings = rbacDraft ||
    rbacPolicy?.settings || {
      scopes: a.rbac_scopes || ['groups'],
      default_role: '',
      policy_csv: '',
    };
  const scopesText = Array.isArray(settings.scopes)
    ? settings.scopes.join(', ')
    : String(settings.scopes || '');
  const defaultRoleText = settings.default_role || '';
  const policyCsv = settings.policy_csv || '';
  const parsed = parseCsvRows(policyCsv);

  const rQuery = String(rbacQuery).trim().toLowerCase();
  const filteredRules = parsed.rules.filter((r) => {
    if (rbacEffect && String(r.effect).toLowerCase() !== rbacEffect) return false;
    return (
      !rQuery ||
      `${r.subject} ${r.resource} ${r.action} ${r.object} ${r.effect}`.toLowerCase().includes(rQuery)
    );
  });
  const rulesP = pageWindow(filteredRules.length, rbacRulePage, 6);
  const pagedRules = filteredRules.slice(rulesP.start, rulesP.end);

  const groupsP = pageWindow(groups.length, scimGroupPage, 5);
  const pagedGroups = groups.slice(groupsP.start, groupsP.end);

  const tokP = pageWindow(tokens.length, scimTokenPage, 4);
  const pagedTokens = tokens.slice(tokP.start, tokP.end);

  const scimSection =
    scimActive || users.length || groups.length
      ? `<section class="panel">
      <div class="panel-heading"><h2>${e(t('access.directory'))}</h2><span class="listing-count">${users.length} ${e(t('access.users').toLowerCase())} · ${groups.length} ${e(t('access.groups').toLowerCase())}</span></div>
      <div class="panel-body access-rbac-stack">
        ${masterDetail({
          toolbarHtml: masterToolbar({
            searchId: 'scim-search',
            searchValue: scimQuery,
            searchPlaceholder: t('filter.search'),
            searchLabel: t('access.search_users'),
            filterId: 'scim-status-filter',
            filterLabel: t('access.user_status'),
            filterValue: scimStatus,
            filterOptions: [
              ['', t('filter.all')],
              ['active', t('access.status.active')],
              ['suspended', t('access.status.suspended')],
            ],
          }),
          rowsHtml:
            pagedUsers
              .map((u) =>
                masterRow({
                  attr: 'data-select-scim-user',
                  value: u.id,
                  title: u.display_name || u.user_name,
                  sub: u.groups.join(', ') || t('access.no_groups'),
                  metaHtml: `<span class="badge ${u.active ? 'dark' : 'outline'}">${e(t(u.active ? 'access.status.active' : 'access.status.suspended'))}</span>`,
                  selected: u.id === activeScimId,
                }),
              )
              .join('') || `<div class="empty-state">${e(t('access.no_scim_users'))}</div>`,
          detailHtml:
            pagedUsers
              .map((u) =>
                detailPaneItem({
                  attr: 'data-detail-scim-user',
                  value: u.id,
                  selected: u.id === activeScimId,
                  bodyHtml: `<section class="panel"><div class="panel-heading"><h3>${e(u.display_name || u.user_name)}</h3><button type="button" class="button secondary" data-scim-user-toggle="${e(u.id)}" data-scim-next="${u.active ? 'false' : 'true'}">${e(t(u.active ? 'access.suspend' : 'access.activate'))}</button></div>${keyValueList([
                    [t('access.username'), e(u.user_name), { mono: true }],
                    [t('access.groups'), e(u.groups.join(', ') || '—'), { mono: true }],
                    [t('access.status'), e(t(u.active ? 'access.status.active' : 'access.status.suspended'))],
                  ])}</section>`,
                }),
              )
              .join('') || `<section class="panel"><div class="empty-state">${e(t('detail.select_item'))}</div></section>`,
          footerHtml: pagination('ScimUsers', scimP),
        })}
        ${foldPanel({
          summaryLeft: `${e(t('access.groups'))} (${groups.length})`,
          bodyHtml: pagedTable({
            headHtml: `<tr><th>${e(t('access.th.group'))}</th><th>${e(t('access.th.members'))}</th></tr>`,
            bodyHtml: pagedGroups
              .map((g) => `<tr><td class="mono">${e(g.display_name)}</td><td>${g.members?.length || 0}</td></tr>`)
              .join(''),
            emptyHtml: e(t('access.no_scim_groups')),
            scope: 'ScimGroups',
            pageInfo: groupsP,
            size: 'sm',
          }),
          className: 'cluster-fold access-editor-details',
        })}
      </div>
    </section>`
      : '';

  const rbacToolbar = masterToolbar({
    searchId: 'rbac-search',
    searchValue: rbacQuery,
    searchPlaceholder: t('access.search_rules'),
    searchLabel: t('access.search_rules'),
    filterId: 'rbac-effect-filter',
    filterLabel: t('access.effect_filter'),
    filterValue: rbacEffect,
    filterOptions: [
      ['', t('filter.all')],
      ['allow', t('access.effect.allow')],
      ['deny', t('access.effect.deny')],
    ],
  });

  const rbacEditor = foldPanel({
    summaryLeft: e(t('access.edit_csv')),
    open: Boolean(rbacDraft || rbacFeedback),
    className: 'cluster-fold access-editor-details',
    bodyHtml: `<form id="rbac-editor-form" class="access-editor-col">
      <div class="access-preset-row">
        <button type="button" class="button secondary" data-rbac-preset="bucket-viewer">${e(t('access.preset.bucket_viewer'))}</button>
        <button type="button" class="button secondary" data-rbac-preset="share-editor">${e(t('access.preset.share_editor'))}</button>
        <button type="button" class="button secondary" data-rbac-preset="readonly-admin">${e(t('access.preset.readonly_admin'))}</button>
      </div>
      <label for="rbac-scopes">${e(t('access.claim_scopes'))}</label>
      <input id="rbac-scopes" value="${e(scopesText)}" placeholder="groups, scim_groups" />
      <label for="rbac-default-role">${e(t('access.default_role'))}</label>
      <input id="rbac-default-role" value="${e(defaultRoleText)}" placeholder="role:viewer" />
      <label for="rbac-csv">${e(t('access.policy_csv'))}</label>
      <textarea id="rbac-csv" rows="8" spellcheck="false">${e(policyCsv)}</textarea>
      ${rbacFeedback ? `<p class="notice">${e(rbacFeedback)}</p>` : ''}
      <div class="access-inline-actions">
        <button type="submit" class="button primary">${e(t('access.save_policy'))}</button>
      </div>
    </form>`,
  });

  const accessLevelLabel = TIER_KEYS[session?.viewer_range?.access_level]
    ? t(TIER_KEYS[session.viewer_range.access_level])
    : session?.is_admin
      ? t('access.role_admin')
      : t('access.role_user');

  return `<div class="access-stack">
    <div class="access-provider-grid">
      <section class="panel access-panel">
        <div class="panel-body">
          <span class="access-icon">${icon('shield')}</span>
          <div class="access-title-row"><h2>${e(t('access.oidc'))}</h2>${badge(!authStatus ? 'unknown' : a.oidc_configured ? 'configured' : 'disabled')}</div>
          ${keyValueList([
            [t('access.flow'), 'Authorization Code + PKCE'],
            [t('access.issuer'), e(a.oidc_issuer || '—'), { mono: true, title: a.oidc_issuer || '—' }],
          ])}
        </div>
      </section>
      <section class="panel access-panel">
        <div class="panel-body">
          <span class="access-icon">${icon('external')}</span>
          <div class="access-title-row"><h2>${e(t('access.saml'))}</h2>${badge(!authStatus ? 'unknown' : a.saml_configured ? 'configured' : 'disabled')}</div>
          ${keyValueList([
            [t('access.entity_id'), e(a.saml_entity_id || '—'), { mono: true, title: a.saml_entity_id || '—' }],
            [t('access.acs_endpoint'), '/auth/saml/acs', { mono: true }],
          ])}
          <div class="access-inline-actions">
            <button type="button" class="button secondary" data-copy-text="/auth/saml/metadata">${e(t('access.copy_saml'))}</button>
          </div>
        </div>
      </section>
      <section class="panel access-panel">
        <div class="panel-body">
          <span class="access-icon">${icon('activity')}</span>
          <div class="access-title-row"><h2>${e(t('access.scim'))}</h2>${badge(!authStatus ? 'unknown' : scimActive ? 'configured' : 'disabled')}</div>
          ${keyValueList([
            [t('access.endpoint'), '/scim/v2', { mono: true }],
            [
              t('access.directory_summary'),
              `${users.length} ${e(t('access.users').toLowerCase())} · ${groups.length} ${e(t('access.groups').toLowerCase())}`,
            ],
          ])}
          <form id="scim-token-form" class="access-token-form">
            <input id="scim-token-name" name="name" placeholder="${e(t('access.token_label'))}" maxlength="64" required />
            <button class="button secondary" type="submit">${e(t('access.issue_token'))}</button>
          </form>
          ${issuedScimToken ? `<div class="notice"><div><strong>${e(issuedScimToken.name)}</strong><p class="mono">${e(issuedScimToken.token)}</p></div></div>` : ''}
          ${tokens.length ? pagedSurface({ size: 'xs', bodyHtml: `<ul class="token-list">${pagedTokens.map((tok) => `<li><span class="mono">${e(tok.name)} (${e(tok.prefix)}…)</span>${tok.revoked ? `<span class="badge outline">${e(t('access.revoked'))}</span>` : `<button type="button" class="text-button" data-scim-token-revoke="${e(tok.id)}">${e(t('access.revoke'))}</button>`}</li>`).join('')}</ul>`, footerHtml: pagination('ScimTokens', tokP) }) : ''}
        </div>
      </section>
      <section class="panel access-panel">
        <div class="panel-body">
          <span class="access-icon">${icon('lock')}</span>
          <div class="access-title-row"><h2>${e(t('access.local'))}</h2>${badge(!authStatus ? 'unknown' : local ? 'configured' : 'disabled')}</div>
          ${keyValueList([
            [t('access.account'), 'admin'],
            [
              t('access.provisioned'),
              !authStatus ? '—' : e(a.local_admin_initialized ? t('access.yes') : t('access.no')),
            ],
          ])}
        </div>
      </section>
    </div>

    ${scimSection}

    <section class="panel access-session">
      <div class="panel-heading">
        <h2>${e(t('access.rbac'))}</h2>
        ${badge(!authStatus ? 'unknown' : rbacPolicy?.configured || a.rbac_configured ? 'configured' : 'disabled')}
      </div>
      ${keyValueList([
        [t('access.claims'), e((a.rbac_scopes || []).join(', ') || '—'), { mono: true }],
        [
          t('access.rules'),
          `${parsed.grants.length} ${e(t('access.bindings'))} · ${parsed.rules.length} ${e(t('access.rules_unit'))}`,
        ],
      ])}
      <div class="panel-body access-rbac-stack">
        ${rbacToolbar}
        ${pagedTable({
          headHtml: `<tr><th>${e(t('access.th.subject'))}</th><th>${e(t('access.th.resource'))}</th><th>${e(t('access.th.action'))}</th><th>${e(t('access.th.object'))}</th><th>${e(t('access.th.effect'))}</th></tr>`,
          bodyHtml: pagedRules
            .map(
              (r) =>
                `<tr><td class="mono">${e(r.subject)}</td><td class="mono">${e(r.resource)}</td><td class="mono">${e(r.action)}</td><td class="mono">${e(r.object)}</td><td><span class="badge ${r.effect === 'deny' ? 'outline' : 'dark'}">${e(r.effect)}</span></td></tr>`,
            )
            .join(''),
          emptyHtml: e(parsed.rules.length ? t('access.no_matching_rules') : t('access.no_rules')),
          scope: 'RbacRules',
          pageInfo: rulesP,
          size: 'md',
        })}
        ${rbacEditor}
      </div>
    </section>

    <section class="panel access-session">
      <div class="panel-heading"><h2>${e(t('access.session'))}</h2></div>
      ${keyValueList([
        [t('access.principal'), e(session?.principal || '—'), { mono: true }],
        [t('access.provider'), e((session?.provider || 'local').toUpperCase()), { mono: true }],
        [t('access.access_level'), e(accessLevelLabel)],
        [t('access.expires'), e(expires), { mono: true }],
      ])}
    </section>
  </div>`;
}
