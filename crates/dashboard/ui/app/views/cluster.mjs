import { badge, byteText, escapeHtml as e, number, percent } from '../format.mjs';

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
    default:
      return { action, target_node_id: targetNodeId };
  }
}

export function previewSummary(preview) {
  if (!preview) return '';
  return `<div class="key-values">
    <div><span>Action</span><strong class="mono">${e(preview.action)}</strong></div>
    <div><span>Target</span><strong class="mono">${e(preview.target)}</strong></div>
    <div><span>Token TTL</span><strong class="mono">${e(preview.ttl_seconds)}s</strong></div>
    <div><span>Digest</span><strong class="mono">${e(String(preview.confirmation_digest || '').slice(0, 16))}…</strong></div>
  </div>
  <p class="operation-warning">${e(preview.impact || 'Confirm this administrative operation.')}</p>`;
}

function adaptiveTierLabel(pct) {
  const threshold = Number(pct) || 50;
  if (threshold >= 85) return `<85% (high pressure >=85% disk)`;
  if (threshold >= 70) return `<70% (elevated 75–85% disk)`;
  return `<50% (normal <75% disk)`;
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
  return n > 0 ? new Date(n).toISOString() : 'Never';
}

function quorumPanel(c) {
  if (!c || c.mode === 'direct') {
    return `<section class="panel"><div class="panel-heading"><h2>Control plane</h2>${badge('direct')}</div><div class="panel-body"><p class="muted">Direct single-agent mode active. Controller quorum and join-token enrollment are bypassed.</p></div></section>`;
  }
  const peers = Array.isArray(c.controllers) ? c.controllers : [];
  const rows = peers
    .map(
      (p) =>
        `<tr><td><strong>${e(p.node_id)}</strong></td><td class="mono">${e(p.addr)}</td><td>${badge(p.is_leader ? 'leader' : 'follower')}</td><td>${badge(p.reachable ? 'ready' : 'unreachable')}</td><td class="mono">${e(number(p.durable_order))}</td></tr>`,
    )
    .join('');
  const tokens = (Array.isArray(c.join_tokens) ? c.join_tokens : []).filter((t) => !t.revoked);
  const tokenRows = tokens
    .map(
      (t) =>
        `<tr><td class="mono">${e(String(t.token_id || '').slice(0, 12))}…</td><td>${badge(t.role)}</td><td class="mono">${e(t.node_hint || 'any')}</td><td class="mono">${e(number(t.used_count))}/${e(number(t.max_uses))}</td><td><button class="button secondary" type="button" data-cluster-op="join_token_revoke" data-token-id="${e(t.token_id)}">Revoke</button></td></tr>`,
    )
    .join('');
  const tokensTable = tokens.length
    ? `<div class="agent-metrics-block"><h4>Active join tokens (${tokens.length})</h4><div class="table-wrap"><table><thead><tr><th>Token ID</th><th>Role</th><th>Node hint</th><th>Uses</th><th>Action</th></tr></thead><tbody>${tokenRows}</tbody></table></div></div>`
    : '';
  return `<section class="panel"><div class="panel-heading"><h2>Controller quorum</h2><div class="cluster-actions">${badge(c.quorum_size > 1 ? 'ha' : 'single')}<button class="button secondary" type="button" data-cluster-op="join_token_issue">Issue join token</button></div></div><div class="panel-body"><div class="key-values">
    <div><span>Cluster ID</span><strong class="mono">${e(c.cluster_id)}</strong></div>
    <div><span>Term / Revision</span><strong class="mono">T${e(c.term)} · R${e(c.revision)}</strong></div>
    <div><span>Committed / Applied</span><strong class="mono">${e(number(c.committed_order))} / ${e(number(c.applied_order))}</strong></div>
    <div><span>Quorum / Certs / Tokens</span><strong class="mono">q=${e(c.quorum_size)} · ${e(c.issued_certs_count)} certs · ${e(c.active_join_tokens)} active tokens</strong></div>
    <div><span>CA SHA-256 Pin</span><strong class="mono">${e(String(c.ca_sha256_pin || '').slice(0, 16))}…</strong></div>
  </div><div class="table-wrap"><table><thead><tr><th>Controller</th><th>Endpoint</th><th>Role</th><th>Reachable</th><th>Durable order</th></tr></thead><tbody>${rows || '<tr><td colspan="5"><div class="empty-state">No controller peers reported</div></td></tr>'}</tbody></table></div>${tokensTable}</div></section>`;
}

function replicaGroupsPanel(c) {
  const groups = Array.isArray(c?.replica_groups) ? c.replica_groups : [];
  if (!groups.length) return '';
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
            ? `<button class="button secondary" type="button" data-cluster-op="repl_step_down" data-target="${e(m.node_id)}" data-group="${e(g.group_id)}" data-expected-term="${e(g.term)}">Step down</button>`
            : `<button class="button secondary" type="button" data-cluster-op="repl_promote" data-target="${e(m.node_id)}" data-group="${e(g.group_id)}" data-new-term="${e((Number(g.term) || 0) + 1)}" data-min-order="${e(maxOrder)}">Promote</button>`;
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
      return `<article class="panel" data-group="${e(g.group_id)}">
        <div class="panel-heading">
          <div><h3>Tier 1 group ${e(String(g.group_id || '').slice(0, 12))}…</h3><small class="mono">Primary: ${e(g.leader_node_id || g.leader_replica)} · T${e(g.term)} · q=${e(g.quorum_size)}/${e(members.length)}</small></div>
          ${g.sub_quorum_fail_closed ? badge('sub_quorum_fail_closed') : badge('ready')}
        </div>
        <div class="panel-body">
          ${alertBanner}
          <div class="key-values">
            <div><span>AuthorityTerm</span><strong class="mono">T${e(g.term)}</strong></div>
            <div><span>Quorum</span><strong class="mono">${e(g.quorum_size)} of ${e(members.length)}</strong></div>
            <div><span>Last promotion</span><strong class="mono">${e(formatTimestamp(g.last_promotion_ms))}</strong></div>
            <div><span>Failover safety</span><strong>${g.sub_quorum_fail_closed ? badge('sub_quorum_fail_closed') : badge('ready')}</strong></div>
          </div>
          <div class="table-wrap"><table><thead><tr><th>Replica</th><th>Role</th><th>State</th><th>Term</th><th>Committed / Applied</th><th>Lag</th><th>Reachable</th><th>Action</th></tr></thead><tbody>${rows || '<tr><td colspan="8"><div class="empty-state">No replicas in group</div></td></tr>'}</tbody></table></div>
        </div>
      </article>`;
    })
    .join('');
  return `<section class="cluster-groups"><div class="section-toolbar"><h2>Tier 1 quorum &amp; auto-failover (${groups.length})</h2><span class="muted">RPO=0 quorum leadership and fencing state</span></div>${cards}</section>`;
}

function agentCard(agent) {
  const d = agent.disk || {};
  const m = agent.memory || {};
  const r = agent.replication || null;
  const hitDenom = (m.s3_fifo_hits_total || 0) + (m.s3_fifo_misses_total || 0);
  const hitRate = hitDenom > 0 ? `${(((m.s3_fifo_hits_total || 0) * 100) / hitDenom).toFixed(1)}%` : '—';
  const diskUtilPct = percent(d.committed_bytes, d.capacity_bytes).toFixed(1);
  const deadBytes = Number(d.reusable_bytes) || 0;
  const liveBytes = Math.max(0, (Number(d.committed_bytes) || 0) - deadBytes);
  const cordonAction = agent.node_state === 'cordoned' ? 'node_uncordon' : 'node_cordon';
  const cordonLabel = agent.node_state === 'cordoned' ? 'Uncordon' : 'Cordon';

  let replSection = '';
  let replButtons = '';
  if (r) {
    const autoSeal = r.auto_seal || {};
    const orphanGc = r.orphan_gc || {};
    const rec = r.last_reconcile || null;
    const lag = Math.max(0, (Number(r.committed_order) || 0) - (Number(r.applied_order) || 0));
    const brakeText = formatBrakeReason(rec?.brake_triggered);
    const healthyStripes = rec ? number(rec.stripes_healthy) : '—';
    const degradedStripes = rec ? number(rec.stripes_degraded) : '—';
    const groupId = r.group || agent.group_id || '';
    const isPrimary = r.role === 'primary';
    replSection = `<div class="agent-metrics-block"><h4>Tier 1 quorum &amp; Tier 2 EC</h4><div class="key-values">
        <div><span>Role / Term</span><strong class="mono">${e(r.role)} · T${e(r.term)}${r.fenced ? ' (fenced)' : ''}</strong></div>
        <div><span>Committed / Applied / Lag</span><strong class="mono">${e(number(r.committed_order))} / ${e(number(r.applied_order))} · lag ${e(number(lag))}</strong></div>
        <div><span>EC Shards / Manifests</span><strong class="mono">${e(number(r.local_shards))} (${byteText(r.local_shard_bytes)}) · ${e(number(r.stripe_manifests))} stripes</strong></div>
        <div><span>Stripes (Healthy / Degraded)</span><strong class="mono">${e(healthyStripes)} healthy · ${e(degradedStripes)} degraded${rec ? ` · repaired ${e(number(rec.stripes_repaired))}` : ''}</strong></div>
        <div><span>Auto-Seal (Segs / Bytes / Skipped)</span><strong class="mono">${e(number(autoSeal.sealed_segments_total ?? 0))} segs (${byteText(autoSeal.sealed_bytes_total ?? 0)}) · ${e(number(autoSeal.skipped_insufficient_domains_total ?? 0))} skipped</strong></div>
        <div><span>Orphan Shard GC</span><strong class="mono">${e(number(orphanGc.pending_deletes ?? 0))} pending · ${e(number(orphanGc.deleted_remote_shards_total ?? 0))} remote / ${e(number(orphanGc.deleted_local_orphans_total ?? 0))} local · ${byteText(orphanGc.reclaimed_shard_bytes_total ?? 0)}</strong></div>
        <div><span>SelfHealer safety brakes</span><strong>${brakeText ? `${badge('brake_active')} <span class="mono">${e(brakeText)}</span>` : `${badge('brakes_clear')} <span class="muted">Grace · Bandwidth · Down-node ratio</span>`}</strong></div>
      </div></div>`;
    replButtons = `<button class="button secondary" type="button" data-cluster-op="repl_reconcile" data-target="${e(agent.node_id)}">Reconcile EC</button>${
      isPrimary
        ? `<button class="button secondary" type="button" data-cluster-op="repl_step_down" data-target="${e(agent.node_id)}" data-group="${e(groupId)}" data-expected-term="${e(r.term)}">Step down</button>`
        : `<button class="button secondary" type="button" data-cluster-op="repl_promote" data-target="${e(agent.node_id)}" data-group="${e(groupId)}" data-new-term="${e((Number(r.term) || 0) + 1)}" data-min-order="${e(r.applied_order || 0)}">Promote</button>`
    }`;
  }

  return `<article class="panel agent-card" data-agent="${e(agent.node_id)}">
    <div class="panel-heading"><div><h3>${e(agent.node_id)}</h3><small class="mono">${e(agent.rpc_addr)}${agent.rack ? ` · ${e(agent.rack)}` : ''}</small></div>${badge(agent.node_state || 'active')}</div>
    <div class="panel-body">
      <div class="agent-metrics-block"><h4>Online GC &amp; Disk</h4><div class="key-values">
        <div><span>Disk utilization</span><strong class="mono">${e(diskUtilPct)}% (${byteText(d.committed_bytes)} / ${byteText(d.capacity_bytes)})</strong></div>
        <div><span>Live / Dead bytes</span><strong class="mono">${byteText(liveBytes)} live · ${byteText(deadBytes)} dead</strong></div>
        <div><span>Adaptive GC threshold</span><strong class="mono">${e(adaptiveTierLabel(d.gc_adaptive_threshold_percent))}</strong></div>
        <div><span>Pending free segments</span><strong class="mono">${e(number(d.pending_free_segments))} segs</strong></div>
        <div><span>Oldest pinned snapshot</span><strong class="mono">${e(number(d.oldest_pinned_snapshot_age_secs))}s${pinAlertBadge(d.oldest_pinned_snapshot_age_secs, agent.snapshot_pin_ttl_secs)}</strong></div>
        <div><span>GC runs / Reclaimed</span><strong class="mono">${e(number(d.gc_runs_total))} · ${byteText(d.gc_reclaimed_bytes_total)}</strong></div>
      </div></div>
      <div class="agent-metrics-block"><h4>S3-FIFO &amp; Elastic Memory</h4><div class="key-values">
        <div><span>Used / Budget / Cache</span><strong class="mono">${byteText(m.used_bytes)} / ${byteText(m.budget_bytes)} / ${byteText(m.cache_bytes)}</strong></div>
        <div><span>S3-FIFO queues (S/M/G)</span><strong class="mono">${e(number(m.s3_fifo_small_entries))} / ${e(number(m.s3_fifo_main_entries))} / ${e(number(m.s3_fifo_ghost_entries))}</strong></div>
        <div><span>S3-FIFO hit rate / Promos</span><strong class="mono">${e(hitRate)} · ${e(number(m.s3_fifo_promotions_total))}</strong></div>
        <div><span>Elastic reclaims / Denials</span><strong class="mono">${e(number(m.elastic_reclaims_total))} (${byteText(m.elastic_reclaimed_bytes_total)}) · ${e(number(m.memory_denials_total))}</strong></div>
      </div></div>
      ${replSection}
      <div class="management-actions">
        <button class="button secondary" type="button" data-cluster-op="gc_trigger" data-target="${e(agent.node_id)}">Trigger GC</button>
        <button class="button secondary" type="button" data-cluster-op="${cordonAction}" data-target="${e(agent.node_id)}">${cordonLabel}</button>
        <button class="button secondary" type="button" data-cluster-op="node_drain" data-target="${e(agent.node_id)}">Drain</button>
        <button class="button secondary" type="button" data-cluster-op="node_maintenance" data-target="${e(agent.node_id)}">Maintenance</button>
        ${replButtons}
      </div>
    </div>
  </article>`;
}

function auditPanel(audit) {
  const entries = Array.isArray(audit?.entries) ? [...audit.entries].reverse() : [];
  const rows = entries
    .map(
      (entry) =>
        `<tr><td class="mono">#${e(entry.seq)}</td><td class="mono">${e(entry.timestamp_ms ? new Date(entry.timestamp_ms).toISOString() : '—')}</td><td>${e(entry.actor)} <small class="muted">(${e(entry.actor_role)})</small></td><td class="mono">${e(entry.action)}</td><td class="mono">${e(entry.target)}</td><td>${badge(entry.outcome)}</td><td>${e(entry.detail)}</td><td class="mono">${e(String(entry.entry_hash || '').slice(0, 12))}…</td></tr>`,
    )
    .join('');
  return `<section class="panel"><div class="panel-heading"><h2>Immutable audit log</h2><span class="mono muted">Head #${e(audit?.head_seq ?? 0)}</span></div><div class="table-wrap"><table><thead><tr><th>Seq</th><th>Timestamp</th><th>Actor</th><th>Action</th><th>Target</th><th>Outcome</th><th>Detail</th><th>BLAKE3</th></tr></thead><tbody>${rows || '<tr><td colspan="8"><div class="empty-state">No audit records yet</div></td></tr>'}</tbody></table></div></section>`;
}

export function cluster(_snapshot, state = {}) {
  const c = state.clusterSnapshot || null;
  const audit = state.auditLog || null;
  const agents = Array.isArray(c?.agents) ? c.agents : [];
  return `<div class="cluster-layout">
    ${quorumPanel(c)}
    ${replicaGroupsPanel(c)}
    <section class="cluster-agents"><div class="section-toolbar"><h2>Storage agents (${agents.length})</h2><span class="muted">Aggregated live telemetry</span></div>${agents.length ? `<div class="agent-grid">${agents.map(agentCard).join('')}</div>` : '<div class="panel"><div class="empty-state">No storage agents connected</div></div>'}</section>
    ${auditPanel(audit)}
  </div>`;
}
