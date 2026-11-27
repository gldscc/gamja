import { badge, byteText, escapeHtml as e, number, percent } from '../format.mjs';
import { pageWindow, pagination } from '../controls/pagination.mjs';
import { t } from '../i18n.mjs';
import { tablesPanel } from './tables.mjs';
import { erasureAutoBanner } from './ops.mjs';
import {
  actionPicker,
  detailPaneItem,
  foldPanel,
  keyValueList,
  masterDetail,
  masterRow,
  masterToolbar,
  pagedTable,
  summaryBar,
} from './primitives.mjs';

const DEFAULT_PIN_TTL_SECS = 1800;

export function buildAdminOp(action, targetNodeId = '', extra = {}) {
  switch (action) {
    case 'join_token_issue':
      return {
        action,
        role: extra.role || 'agent',
        node_hint: extra.node_hint || null,
        ttl_secs: Number(extra.ttl_secs) || 3600,
        max_uses: Number(extra.max_uses) || 1,
      };
    case 'join_token_revoke':
      return { action, token_id: extra.token_id || '' };
    case 'node_cordon':
    case 'node_uncordon':
    case 'node_drain':
    case 'node_maintenance':
      return {
        action,
        target_node_id: targetNodeId,
        reason: extra.reason || 'operator action',
      };
    case 'gc_trigger':
      return {
        action,
        target_node_id: targetNodeId,
        mark_timeout_ms: Number(extra.mark_timeout_ms) || 5000,
        dry_run: Boolean(extra.dry_run),
      };
    case 'repl_reconcile':
      return { action, target_node_id: targetNodeId };
    case 'repl_step_down':
      return {
        action,
        target_node_id: targetNodeId,
        group: extra.group || '',
        expected_term: Number(extra.expected_term) || 1,
        drain_timeout_ms: Number(extra.drain_timeout_ms) || 10000,
      };
    case 'repl_promote':
      return {
        action,
        target_node_id: targetNodeId,
        group: extra.group || '',
        new_term: Number(extra.new_term) || 1,
        min_required_order: Number(extra.min_required_order) || 0,
        peers: Array.isArray(extra.peers) ? extra.peers : [],
      };
    case 'table_split_partition':
      return {
        action,
        table: extra.table || targetNodeId || '',
        partition_id: Number(extra.partition_id) || 1,
        ...(extra.split_key_hex ? { split_key_hex: extra.split_key_hex } : {}),
        ...(extra.expected_epoch ? { expected_epoch: Number(extra.expected_epoch) } : {}),
      };
    case 'table_compact_vectors':
      return {
        action,
        table: extra.table || targetNodeId || '',
        index_name: extra.index_name || '',
        ...(extra.partition_id ? { partition_id: Number(extra.partition_id) } : {}),
      };
    default:
      return { action, target_node_id: targetNodeId };
  }
}

const ACTION_TIP_KEYS = {
  join_token_issue: 'cluster.issue_token.tip',
  join_token_revoke: 'cluster.revoke_token.tip',
  node_cordon: 'cluster.cordon.tip',
  node_uncordon: 'cluster.uncordon.tip',
  node_drain: 'cluster.drain.tip',
  node_maintenance: 'cluster.maintenance.tip',
  gc_trigger: 'cluster.gc.tip',
  repl_reconcile: 'cluster.reconcile.tip',
  repl_step_down: 'cluster.step_down.tip',
  repl_promote: 'cluster.promote.tip',
  table_split_partition: 'cluster.table_split.tip',
  table_compact_vectors: 'cluster.table_compact.tip',
};

function actionDescription(action) {
  return ACTION_TIP_KEYS[action] ? t(ACTION_TIP_KEYS[action]) : '';
}

export function previewSummary(preview) {
  if (!preview) return '';
  const summary = actionDescription(preview.action) || t('cluster.preview.default_summary');
  return `<p class="muted">${e(summary)}</p>
  ${keyValueList([
    [t('cluster.preview.action'), e(preview.action), { mono: true }],
    [t('cluster.preview.target'), e(preview.target), { mono: true }],
    [t('cluster.preview.ttl'), `${e(preview.ttl_seconds)}s`, { mono: true }],
    [t('cluster.preview.digest'), `${e(String(preview.confirmation_digest || '').slice(0, 16))}…`, { mono: true }],
  ])}
  <p class="operation-warning">${e(preview.impact || t('cluster.preview.default_impact'))}</p>`;
}

function adaptiveTierLabel(pct) {
  const threshold = Number(pct) || 50;
  if (threshold >= 85) return '<85% (high pressure >=85% disk)';
  if (threshold >= 70) return '<70% (elevated 75–85% disk)';
  return '<50% (normal <75% disk)';
}

function pinAlertBadge(ageSecs, ttlSecs = DEFAULT_PIN_TTL_SECS) {
  const age = Number(ageSecs) || 0;
  const ttl = Number(ttlSecs) > 0 ? Number(ttlSecs) : DEFAULT_PIN_TTL_SECS;
  if (age >= ttl) return ` ${badge('pin_expired')}`;
  if (age >= Math.floor((ttl * 2) / 3)) return ` ${badge('pin_warning')}`;
  return '';
}

function formatBrakeReason(brake) {
  if (!brake) return null;
  if (typeof brake === 'string') return brake;
  switch (brake.reason) {
    case 'grace_window_pending':
      return 'Grace window pending';
    case 'cluster_unhealthy_ratio_exceeded': {
      const pct = ((Number(brake.limit_bps) || 0) / 100).toFixed(2);
      return `Down-node circuit breaker (${brake.unhealthy_nodes}/${brake.total_nodes} > ${pct}%)`;
    }
    case 'bandwidth_budget_exhausted':
      return 'Bandwidth cap exhausted';
    case 'insufficient_healthy_targets':
      return 'Insufficient healthy failure domains';
    default:
      return String(brake.reason || 'Active');
  }
}

function formatTimestamp(ms) {
  const n = Number(ms) || 0;
  return n > 0 ? new Date(n).toISOString() : t('cluster.never');
}

function quorumPanel(c, state = {}) {
  if (!c || c.mode === 'direct') {
    return `<section class="panel"><div class="panel-heading"><h2>${e(t('cluster.control_plane'))}</h2>${badge('direct')}</div><div class="panel-body"><p class="muted">${e(t('cluster.direct_mode'))}</p></div></section>`;
  }
  const peers = Array.isArray(c.controllers) ? c.controllers : [];
  const peerP = pageWindow(peers.length, state.controllerPage || 1, 5);
  const rows = peers
    .slice(peerP.start, peerP.end)
    .map(
      (p) =>
        `<tr><td><strong>${e(p.node_id)}</strong></td><td class="mono">${e(p.addr)}</td><td>${badge(p.is_leader ? 'leader' : 'follower')}</td><td>${badge(p.reachable ? 'ready' : 'unreachable')}</td><td class="mono">${e(number(p.durable_order))}</td></tr>`,
    )
    .join('');
  const tokens = (Array.isArray(c.join_tokens) ? c.join_tokens : []).filter((tok) => !tok.revoked);
  const tokP = pageWindow(tokens.length, state.joinTokenPage || 1, 5);
  const tokenRows = tokens
    .slice(tokP.start, tokP.end)
    .map(
      (tok) =>
        `<tr><td class="mono">${e(String(tok.token_id || '').slice(0, 12))}…</td><td>${badge(tok.role)}</td><td class="mono">${e(tok.node_hint || 'any')}</td><td class="mono">${e(number(tok.used_count))}/${e(number(tok.max_uses))}</td><td><button class="button secondary" type="button" data-cluster-op="join_token_revoke" data-token-id="${e(tok.token_id)}">${e(t('access.revoke'))}</button></td></tr>`,
    )
    .join('');
  const tokensTable = tokens.length
    ? `<div class="agent-metrics-block"><h4>${e(t('cluster.active_tokens'))} (${tokens.length})</h4>${pagedTable({
        headHtml: `<tr><th>${e(t('cluster.th.token_id'))}</th><th>${e(t('cluster.th.role'))}</th><th>${e(t('cluster.th.node_hint'))}</th><th>${e(t('cluster.th.uses'))}</th><th>${e(t('cluster.th.action'))}</th></tr>`,
        bodyHtml: tokenRows,
        emptyHtml: '',
        scope: 'JoinTokens',
        pageInfo: tokP,
        size: 'xs',
      })}</div>`
    : '';
  const bodyHtml = `${keyValueList([
    [t('cluster.kv.cluster_id'), e(c.cluster_id), { mono: true }],
    [t('cluster.kv.term_rev'), `T${e(c.term)} · R${e(c.revision)}`, { mono: true }],
    [
      t('cluster.kv.committed_applied'),
      `${e(number(c.committed_order))} / ${e(number(c.applied_order))}`,
      { mono: true },
    ],
    [
      t('cluster.kv.quorum_certs'),
      `q=${e(c.quorum_size)} · ${e(c.issued_certs_count)} certs · ${e(c.active_join_tokens)} active tokens`,
      { mono: true },
    ],
    [t('cluster.kv.ca_pin'), `${e(String(c.ca_sha256_pin || '').slice(0, 16))}…`, { mono: true }],
  ])}
  ${pagedTable({
    headHtml: `<tr><th>${e(t('cluster.th.controller'))}</th><th>${e(t('cluster.th.endpoint'))}</th><th>${e(t('cluster.th.role'))}</th><th>${e(t('cluster.th.reachable'))}</th><th>${e(t('cluster.th.durable_order'))}</th></tr>`,
    bodyHtml: rows,
    emptyHtml: e(t('cluster.no_controllers')),
    scope: 'Controllers',
    pageInfo: peerP,
    size: 'sm',
  })}
  ${tokensTable}`;
  return foldPanel({
    summaryLeft: `${e(t('cluster.quorum'))} <small class="mono muted">${e(c.cluster_id)} · T${e(c.term)} · R${e(c.revision)} · q=${e(c.quorum_size)}</small>`,
    summaryRight: `<span class="cluster-actions">${badge(c.quorum_size > 1 ? 'ha' : 'single')}<button class="button secondary" type="button" data-cluster-op="join_token_issue" data-tooltip="${e(actionDescription('join_token_issue'))}">${e(t('cluster.issue_token'))}</button></span>`,
    bodyHtml,
    open: tokens.length > 0,
  });
}

function replicaGroupsPanel(c) {
  const groups = Array.isArray(c?.replica_groups) ? c.replica_groups : [];
  if (!groups.length) return '';
  const hasSubQuorum = groups.some((g) => g.sub_quorum_fail_closed);
  const cards = groups
    .map((g) => {
      const members = Array.isArray(g.members) ? g.members : [];
      const maxOrder = members.reduce(
        (acc, m) => Math.max(acc, Number(m.committed_order) || 0, Number(m.applied_order) || 0),
        0,
      );
      const alertBanner = g.sub_quorum_fail_closed
        ? `<p class="operation-warning">Auto-failover blocked: fewer than ${e(g.quorum_size)} of ${e(members.length)} replicas are reachable. Writes fail closed until quorum returns or manual break-glass force-recover is executed.</p>`
        : '';
      const rows = members
        .map((m) => {
          const isPrimary = m.role === 'primary';
          const actionBtn = isPrimary
            ? `<button class="button secondary" type="button" data-cluster-op="repl_step_down" data-target="${e(m.node_id)}" data-group="${e(g.group_id)}" data-expected-term="${e(g.term)}">${e(t('cluster.step_down'))}</button>`
            : `<button class="button secondary" type="button" data-cluster-op="repl_promote" data-target="${e(m.node_id)}" data-group="${e(g.group_id)}" data-new-term="${e((Number(g.term) || 0) + 1)}" data-min-order="${e(maxOrder)}">${e(t('cluster.promote'))}</button>`;
          return `<tr>
            <td><strong>${e(m.node_id)}</strong></td>
            <td>${badge(m.role)}</td>
            <td>${badge(m.node_state)}</td>
            <td class="mono">T${e(m.term)}</td>
            <td class="mono">${e(number(m.committed_order))} / ${e(number(m.applied_order))}</td>
            <td class="mono">${e(number(m.lag))}</td>
            <td>${badge(m.reachable ? 'ready' : 'unreachable')}</td>
            <td>${actionBtn}</td>
          </tr>`;
        })
        .join('');
      const metaList = keyValueList([
        [t('cluster.kv.authority_term'), `T${e(g.term)}`, { mono: true }],
        [t('cluster.kv.quorum'), `${e(g.quorum_size)} of ${e(members.length)}`, { mono: true }],
        [t('cluster.kv.last_promotion'), e(formatTimestamp(g.last_promotion_ms)), { mono: true }],
        [
          t('cluster.kv.failover_safety'),
          g.sub_quorum_fail_closed ? badge('sub_quorum_fail_closed') : badge('ready'),
        ],
      ]);
      return `<article class="panel" data-group="${e(g.group_id)}">
        <div class="panel-heading">
          <div><h3>${e(t('cluster.tier1_group'))} ${e(String(g.group_id || '').slice(0, 12))}…</h3><small class="mono">Primary: ${e(g.leader_node_id || g.leader_replica)} · T${e(g.term)} · q=${e(g.quorum_size)}/${e(members.length)}</small></div>
          ${g.sub_quorum_fail_closed ? badge('sub_quorum_fail_closed') : badge('ready')}
        </div>
        <div class="panel-body">
          ${alertBanner}
          ${metaList}
          <div class="table-wrap"><table><thead><tr><th>${e(t('cluster.th.replica'))}</th><th>${e(t('cluster.th.role'))}</th><th>${e(t('cluster.th.state'))}</th><th>${e(t('cluster.th.term'))}</th><th>${e(t('cluster.kv.committed_applied'))}</th><th>${e(t('cluster.th.lag'))}</th><th>${e(t('cluster.th.reachable'))}</th><th>${e(t('cluster.th.action'))}</th></tr></thead><tbody>${rows || `<tr><td colspan="8"><div class="empty-state">${e(t('cluster.no_replicas'))}</div></td></tr>`}</tbody></table></div>
        </div>
      </article>`;
    })
    .join('');
  return foldPanel({
    summaryLeft: `${e(t('cluster.tier1_title'))} (${groups.length})`,
    summaryRight: hasSubQuorum ? badge('sub_quorum_fail_closed') : badge('ready'),
    bodyHtml: cards,
    bodyClass: 'cluster-groups',
    open: hasSubQuorum,
  });
}

function agentDisksSection(disks, d, state = {}) {
  const count = disks.length || (d.capacity_bytes ? 1 : 0);
  if (!disks.length) {
    return `<details class="tech-details agent-disks-details">
      <summary>${e(t('cluster.disks'))} (${count})</summary>
      <div class="tech-details-body">${keyValueList([
        [t('cluster.kv.capacity'), byteText(d.capacity_bytes), { mono: true }],
        [t('cluster.kv.committed'), byteText(d.committed_bytes), { mono: true }],
        [t('cluster.kv.reclaimable'), byteText(d.reusable_bytes), { mono: true }],
        [t('cluster.kv.pending_free_segs'), `${e(number(d.pending_free_segments))} segs`, { mono: true }],
      ])}</div>
    </details>`;
  }
  const diskP = pageWindow(disks.length, state.nodeDiskPage || 1, 5);
  const rows = disks
    .slice(diskP.start, diskP.end)
    .map((dk) => {
      const pct = percent(dk.committed_bytes, dk.capacity_bytes).toFixed(0);
      const loc = dk.path || dk.uuid || '—';
      const err = dk.error ? ` <span class="badge outline">${e(dk.error)}</span>` : '';
      return `<tr>
        <td class="mono">device-${String(dk.id).padStart(2, '0')} <small class="muted">(${e(dk.kind)})</small></td>
        <td><span class="mono agent-disk-path" title="${e(loc)}">${e(loc)}</span>${err}</td>
        <td class="mono">${byteText(dk.committed_bytes)} / ${byteText(dk.capacity_bytes)} <small class="muted">(${e(pct)}%)</small></td>
        <td>${badge(dk.state || 'ready')}</td>
      </tr>`;
    })
    .join('');
  return `<details class="tech-details agent-disks-details">
    <summary>${e(t('cluster.disks'))} (${disks.length})</summary>
    ${pagedTable({
      headHtml: `<tr><th>${e(t('cluster.th.disk_id'))}</th><th>${e(t('cluster.th.disk_path'))}</th><th>${e(t('cluster.th.disk_used'))}</th><th>${e(t('cluster.th.disk_state'))}</th></tr>`,
      bodyHtml: rows,
      emptyHtml: e(t('volumes.no_matching')),
      scope: 'NodeDisks',
      pageInfo: diskP,
      size: 'xs',
      wrapClass: 'agent-disk-table',
    })}
  </details>`;
}

function agentCard(agent, fallbackDevices = [], state = {}) {
  const d = agent.disk || {};
  const m = agent.memory || {};
  const r = agent.replication || null;
  const disks = Array.isArray(agent.devices) && agent.devices.length ? agent.devices : fallbackDevices;
  const hitDenom = (m.s3_fifo_hits_total || 0) + (m.s3_fifo_misses_total || 0);
  const hitRate = hitDenom > 0 ? `${(((m.s3_fifo_hits_total || 0) * 100) / hitDenom).toFixed(1)}%` : '—';
  const diskUtilPct = percent(d.committed_bytes, d.capacity_bytes).toFixed(1);
  const deadBytes = Number(d.reusable_bytes) || 0;
  const liveBytes = Math.max(0, (Number(d.committed_bytes) || 0) - deadBytes);
  const cordonAction = agent.node_state === 'cordoned' ? 'node_uncordon' : 'node_cordon';
  const cordonLabel = agent.node_state === 'cordoned' ? t('cluster.uncordon') : t('cluster.cordon');

  let replSection = '';
  if (r) {
    const autoSeal = r.auto_seal || {};
    const orphanGc = r.orphan_gc || {};
    const rec = r.last_reconcile || null;
    const lag = Math.max(0, (Number(r.committed_order) || 0) - (Number(r.applied_order) || 0));
    const brakeText = formatBrakeReason(rec?.brake_triggered);
    const healthyStripes = rec ? number(rec.stripes_healthy) : '—';
    const degradedStripes = rec ? number(rec.stripes_degraded) : '—';
    replSection = `<div class="agent-metrics-block"><h4>${e(t('cluster.diag.tier1_tier2'))}</h4>${keyValueList([
      [t('cluster.kv.role_term'), `${e(r.role)} · T${e(r.term)}${r.fenced ? ' (fenced)' : ''}`, { mono: true }],
      [
        t('cluster.kv.committed_lag'),
        `${e(number(r.committed_order))} / ${e(number(r.applied_order))} · lag ${e(number(lag))}`,
        { mono: true },
      ],
      [
        t('cluster.kv.ec_shards'),
        `${e(number(r.local_shards))} (${byteText(r.local_shard_bytes)}) · ${e(number(r.stripe_manifests))} stripes`,
        { mono: true },
      ],
      [
        t('cluster.kv.stripes'),
        `${e(healthyStripes)} healthy · ${e(degradedStripes)} degraded${rec ? ` · repaired ${e(number(rec.stripes_repaired))}` : ''}`,
        { mono: true },
      ],
      [
        t('cluster.kv.auto_seal'),
        `${e(number(autoSeal.sealed_segments_total ?? 0))} segs (${byteText(autoSeal.sealed_bytes_total ?? 0)}) · ${e(number(autoSeal.skipped_insufficient_domains_total ?? 0))} skipped`,
        { mono: true },
      ],
      [
        t('cluster.kv.orphan_gc'),
        `${e(number(orphanGc.pending_deletes ?? 0))} pending · ${e(number(orphanGc.deleted_remote_shards_total ?? 0))} remote / ${e(number(orphanGc.deleted_local_orphans_total ?? 0))} local · ${byteText(orphanGc.reclaimed_shard_bytes_total ?? 0)}`,
        { mono: true },
      ],
      [
        t('cluster.kv.brakes'),
        brakeText
          ? `${badge('brake_active')} <span class="mono">${e(brakeText)}</span>`
          : `${badge('brakes_clear')} <span class="muted">Grace · Bandwidth · Down-node ratio</span>`,
      ],
    ])}</div>`;
  }

  const memRatio = percent(m.used_bytes, m.budget_bytes);
  const quickSummary = `<div class="agent-quick-grid summary-strip-list">
    <div class="summary-strip">
      <div class="summary-strip-head"><span>${e(t('cluster.disk_gc'))}</span><strong class="mono">${e(diskUtilPct)}%${pinAlertBadge(d.oldest_pinned_snapshot_age_secs, agent.snapshot_pin_ttl_secs)}</strong></div>
      <progress class="progress" max="100" value="${e(diskUtilPct)}" aria-label="${e(agent.node_id)} ${e(t('cluster.kv.disk_util'))}"></progress>
      <div class="summary-strip-sub"><span>${byteText(liveBytes)} live · ${byteText(deadBytes)} reclaimable</span><span>${disks.length ? `${disks.length} ${e(t('cluster.disks').toLowerCase())}` : `${e(number(d.gc_runs_total))} GC runs`}</span></div>
    </div>
    <div class="summary-strip">
      <div class="summary-strip-head"><span>${e(t('cluster.memory_cache'))}</span><strong class="mono">${e(hitRate)} hit</strong></div>
      <progress class="progress" max="100" value="${memRatio.toFixed(1)}" aria-label="${e(agent.node_id)} ${e(t('cluster.memory_cache'))}"></progress>
      <div class="summary-strip-sub"><span>${byteText(m.used_bytes)} / ${byteText(m.budget_bytes)}</span><span>${e(number(m.elastic_reclaims_total))} elastic reclaims</span></div>
    </div>
    ${
      r
        ? `<div class="summary-strip"><div class="summary-strip-head"><span>${e(t('cluster.data_protection'))}</span><strong>${r.last_reconcile?.brake_triggered ? badge('brake_active') : badge(r.role)}</strong></div><div class="summary-strip-sub"><span>${r.last_reconcile ? `${e(number(r.last_reconcile.stripes_healthy))} healthy · ${e(number(r.last_reconcile.stripes_degraded))} degraded` : `${e(number(r.stripe_manifests))} stripes · T${e(r.term)}`}</span><span>${r.fenced ? e(t('cluster.state.fenced')) : e(t('cluster.state.active'))}</span></div></div>`
        : ''
    }
  </div>`;

  const routineOptions = [
    {
      value: 'gc_trigger',
      label: t('cluster.gc'),
      attrs: 'data-cluster-op="gc_trigger"',
      tip: actionDescription('gc_trigger'),
    },
    ...(r
      ? [
          {
            value: 'repl_reconcile',
            label: t('cluster.reconcile'),
            attrs: 'data-cluster-op="repl_reconcile"',
            tip: actionDescription('repl_reconcile'),
          },
        ]
      : []),
  ];
  const cautionOptions = [
    {
      value: cordonAction,
      label: cordonLabel,
      attrs: `data-cluster-op="${cordonAction}"`,
      tip: actionDescription(cordonAction),
    },
    {
      value: 'node_drain',
      label: t('cluster.drain'),
      attrs: 'data-cluster-op="node_drain"',
      tip: actionDescription('node_drain'),
    },
    {
      value: 'node_maintenance',
      label: t('cluster.maintenance'),
      attrs: 'data-cluster-op="node_maintenance"',
      tip: actionDescription('node_maintenance'),
    },
    ...(r
      ? [
          r.role === 'primary'
            ? {
                value: 'repl_step_down',
                label: t('cluster.step_down'),
                attrs: `data-cluster-op="repl_step_down" data-group="${e(r.group || agent.group_id || '')}" data-expected-term="${e(r.term)}"`,
                tip: actionDescription('repl_step_down'),
              }
            : {
                value: 'repl_promote',
                label: t('cluster.promote'),
                attrs: `data-cluster-op="repl_promote" data-group="${e(r.group || agent.group_id || '')}" data-new-term="${e((Number(r.term) || 0) + 1)}" data-min-order="${e(r.applied_order || 0)}"`,
                tip: actionDescription('repl_promote'),
              },
        ]
      : []),
  ];

  const defaultTip = actionDescription('gc_trigger');
  const pickerHtml = actionPicker({
    selectAttr: `data-agent-action data-target="${e(agent.node_id)}"`,
    selectAriaLabel: t('cluster.action'),
    optgroups: [
      { label: t('cluster.routine'), caution: false, options: routineOptions },
      { label: t('cluster.caution'), caution: true, options: cautionOptions },
    ],
    runAttr: `data-agent-run data-target="${e(agent.node_id)}"`,
    runLabel: t('cluster.run'),
    runTip: defaultTip,
    hintAttr: 'data-agent-hint',
    hintText: defaultTip,
  });

  return `<article class="panel agent-card" data-agent="${e(agent.node_id)}">
    <div class="panel-heading"><div><h3>${e(agent.node_id)}</h3><small class="mono">${e(agent.rpc_addr)}${agent.rack ? ` · ${e(agent.rack)}` : ''}</small></div>${badge(agent.node_state || 'active')}</div>
    <div class="panel-body">
      ${quickSummary}
      ${agentDisksSection(disks, d, state)}
      <details class="tech-details">
        <summary>${e(t('cluster.diagnostics'))}</summary>
        <div class="tech-details-body">
          <div class="agent-metrics-block"><h4>${e(t('cluster.diag.gc_disk'))}</h4>${keyValueList([
            [t('cluster.kv.disk_util'), `${e(diskUtilPct)}% (${byteText(d.committed_bytes)} / ${byteText(d.capacity_bytes)})`, { mono: true }],
            [t('cluster.kv.live_dead'), `${byteText(liveBytes)} live · ${byteText(deadBytes)} dead`, { mono: true }],
            [t('cluster.kv.gc_threshold'), e(adaptiveTierLabel(d.gc_adaptive_threshold_percent)), { mono: true }],
            [t('cluster.kv.pending_segs'), `${e(number(d.pending_free_segments))} segs`, { mono: true }],
            [
              t('cluster.kv.oldest_pin'),
              `${e(number(d.oldest_pinned_snapshot_age_secs))}s${pinAlertBadge(d.oldest_pinned_snapshot_age_secs, agent.snapshot_pin_ttl_secs)}`,
              { mono: true },
            ],
            [t('cluster.kv.gc_runs'), `${e(number(d.gc_runs_total))} · ${byteText(d.gc_reclaimed_bytes_total)}`, { mono: true }],
          ])}</div>
          <div class="agent-metrics-block"><h4>${e(t('cluster.diag.s3_fifo'))}</h4>${keyValueList([
            [t('cluster.kv.mem_usage'), `${byteText(m.used_bytes)} / ${byteText(m.budget_bytes)} / ${byteText(m.cache_bytes)}`, { mono: true }],
            [
              t('cluster.kv.fifo_queues'),
              `${e(number(m.s3_fifo_small_entries))} / ${e(number(m.s3_fifo_main_entries))} / ${e(number(m.s3_fifo_ghost_entries))}`,
              { mono: true },
            ],
            [t('cluster.kv.fifo_hit'), `${e(hitRate)} · ${e(number(m.s3_fifo_promotions_total))}`, { mono: true }],
            [
              t('cluster.kv.elastic_reclaims'),
              `${e(number(m.elastic_reclaims_total))} (${byteText(m.elastic_reclaimed_bytes_total)}) · ${e(number(m.memory_denials_total))}`,
              { mono: true },
            ],
          ])}</div>
          ${replSection}
        </div>
      </details>
      ${pickerHtml}
    </div>
  </article>`;
}

function auditPanel(audit, state = {}) {
  const entries = Array.isArray(audit?.entries) ? [...audit.entries].reverse() : [];
  const auditP = pageWindow(entries.length, state.clusterAuditPage || 1, 5);
  const rows = entries
    .slice(auditP.start, auditP.end)
    .map(
      (entry) =>
        `<tr><td class="mono">#${e(entry.seq)}</td><td class="mono">${e(entry.timestamp_ms ? new Date(entry.timestamp_ms).toISOString() : '—')}</td><td>${e(entry.actor)} <small class="muted">(${e(entry.actor_role)})</small></td><td class="mono">${e(entry.action)}</td><td class="mono">${e(entry.target)}</td><td>${badge(entry.outcome)}</td><td>${e(entry.detail)}</td><td class="mono">${e(String(entry.entry_hash || '').slice(0, 12))}…</td></tr>`,
    )
    .join('');
  return foldPanel({
    summaryLeft: e(t('cluster.audit')),
    summaryRight: `<span class="mono muted">Head #${e(audit?.head_seq ?? 0)}</span>`,
    bodyHtml: pagedTable({
      headHtml: `<tr><th>${e(t('cluster.th.seq'))}</th><th>${e(t('cluster.th.timestamp'))}</th><th>${e(t('cluster.th.actor'))}</th><th>${e(t('cluster.th.action'))}</th><th>${e(t('cluster.th.target'))}</th><th>${e(t('cluster.th.outcome'))}</th><th>${e(t('cluster.th.detail'))}</th><th>${e(t('cluster.th.hash'))}</th></tr>`,
      bodyHtml: rows,
      emptyHtml: e(t('cluster.no_audit')),
      scope: 'ClusterAudit',
      pageInfo: auditP,
      size: 'sm',
    }),
  });
}

function clusterSummaryBar(c, agents, audit) {
  const groups = Array.isArray(c?.replica_groups) ? c.replica_groups : [];
  const subQuorum = groups.some((g) => g.sub_quorum_fail_closed);
  const ctrlLabel =
    !c || c.mode === 'direct'
      ? t('cluster.summary.direct_single')
      : c.quorum_size > 1
        ? `HA quorum (q=${c.quorum_size})`
        : t('cluster.summary.single_controller');
  const protectionLabel = !groups.length
    ? t('cluster.summary.standalone')
    : subQuorum
      ? t('cluster.summary.writes_paused')
      : t('cluster.summary.protected');
  const activeCount = agents.filter((a) => (a.node_state || 'active') === 'active').length;
  return summaryBar(
    [
      {
        label: t('cluster.summary.control_plane'),
        valueHtml: e(ctrlLabel),
        subHtml:
          c && c.mode !== 'direct'
            ? `T${e(c.term)} · R${e(c.revision)}`
            : e(t('cluster.summary.controller_bypassed')),
      },
      {
        label: t('cluster.summary.storage_nodes'),
        valueHtml: `${e(number(agents.length))} ${e(t('cluster.summary.connected'))}`,
        subHtml: `${activeCount} ${e(t('cluster.summary.active'))}`,
      },
      {
        label: t('cluster.summary.data_protection'),
        valueHtml: e(protectionLabel),
        subHtml: groups.length
          ? `${groups.length} ${e(t('cluster.summary.tier1_groups'))}`
          : e(t('cluster.summary.local_durability')),
      },
      {
        label: t('cluster.summary.audit_log'),
        valueHtml: `#${e(number(audit?.head_seq ?? 0))}`,
        subHtml: e(t('cluster.summary.audit_chain')),
      },
    ],
    'cluster-summary-bar',
  );
}

export function cluster(_snapshot, state = {}) {
  const c = state.clusterSnapshot || null;
  const audit = state.auditLog || null;
  const agents = Array.isArray(c?.agents) ? c.agents : [];
  const snapDevices = Array.isArray(_snapshot?.devices) ? _snapshot.devices : [];
  const snapPoolId = _snapshot?.volume?.id || '';
  const query = String(state.nodeQuery || '').trim().toLowerCase();
  const stateFilter = String(state.nodeState || '');
  const filtered = agents.filter((a) => {
    const nodeState = a.node_state || 'active';
    if (stateFilter && nodeState !== stateFilter) return false;
    return !query || `${a.node_id} ${a.rpc_addr} ${a.rack || ''}`.toLowerCase().includes(query);
  });
  const nodeP = pageWindow(filtered.length, state.nodePage || 1, 6);
  const pagedAgents = filtered.slice(nodeP.start, nodeP.end);
  const selectedId = pagedAgents.some((a) => a.node_id === state.selectedNode)
    ? state.selectedNode
    : pagedAgents[0]?.node_id || '';
  const listHtml = pagedAgents.length
    ? pagedAgents
        .map((a) => {
          const d = a.disk || {};
          const util = percent(d.committed_bytes, d.capacity_bytes).toFixed(1);
          return masterRow({
            attr: 'data-select-node',
            value: a.node_id,
            title: a.node_id,
            sub: `${util}% · ${a.rpc_addr}`,
            metaHtml: badge(a.node_state || 'active'),
            selected: a.node_id === selectedId,
          });
        })
        .join('')
    : `<div class="empty-state">${e(agents.length ? t('cluster.no_matching_agents') : t('cluster.no_agents'))}</div>`;
  const detailHtml =
    pagedAgents
      .map((a) => {
        const fb = agents.length === 1 || (snapPoolId && a.pool_id === snapPoolId) ? snapDevices : [];
        return detailPaneItem({
          attr: 'data-detail-node',
          value: a.node_id,
          selected: a.node_id === selectedId,
          bodyHtml: agentCard(a, fb, state),
        });
      })
      .join('') || `<section class="panel"><div class="empty-state">${e(t('detail.select_item'))}</div></section>`;
  const toolbarHtml = masterToolbar({
    searchId: 'node-search',
    searchValue: state.nodeQuery || '',
    searchPlaceholder: t('filter.search'),
    searchLabel: t('filter.search'),
    filterId: 'node-state-filter',
    filterLabel: t('cluster.node_state_label'),
    filterValue: stateFilter,
    filterOptions: [
      ['', t('filter.all')],
      ['active', t('cluster.state.active')],
      ['cordoned', t('cluster.state.cordoned')],
      ['draining', t('cluster.state.draining')],
      ['maintenance', t('cluster.state.maintenance')],
      ['fenced', t('cluster.state.fenced')],
    ],
  });
  return `<div class="cluster-layout">
    ${clusterSummaryBar(c, agents, audit)}
    ${erasureAutoBanner(state.erasureStatus || null, _snapshot, c)}
    <section class="cluster-agents">
      <div class="section-toolbar"><div><h2>${e(t('cluster.agents'))} (${filtered.length})</h2></div></div>
      ${masterDetail({ toolbarHtml, rowsHtml: listHtml, detailHtml, footerHtml: pagination('Nodes', nodeP) })}
    </section>
    ${tablesPanel(c, state)}
    ${replicaGroupsPanel(c)}
    ${quorumPanel(c, state)}
    ${auditPanel(audit, state)}
  </div>`;
}
