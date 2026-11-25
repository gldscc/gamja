import { badge, byteText, escapeHtml as e, number } from '../format.mjs';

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
  return `<section class="panel"><div class="panel-heading"><h2>Controller quorum</h2><div class="cluster-actions">${badge(c.quorum_size > 1 ? 'ha' : 'single')}<button class="button secondary" type="button" data-cluster-op="join_token_issue">Issue join token</button></div></div><div class="panel-body"><div class="key-values">
    <div><span>Cluster ID</span><strong class="mono">${e(c.cluster_id)}</strong></div>
    <div><span>Term / Revision</span><strong class="mono">T${e(c.term)} · R${e(c.revision)}</strong></div>
    <div><span>Committed / Applied</span><strong class="mono">${e(number(c.committed_order))} / ${e(number(c.applied_order))}</strong></div>
    <div><span>Quorum / Certs / Tokens</span><strong class="mono">q=${e(c.quorum_size)} · ${e(c.issued_certs_count)} certs · ${e(c.active_join_tokens)} active tokens</strong></div>
    <div><span>CA SHA-256 Pin</span><strong class="mono">${e(String(c.ca_sha256_pin || '').slice(0, 16))}…</strong></div>
  </div><div class="table-wrap"><table><thead><tr><th>Controller</th><th>Endpoint</th><th>Role</th><th>Reachable</th><th>Durable order</th></tr></thead><tbody>${rows || '<tr><td colspan="5"><div class="empty-state">No controller peers reported</div></td></tr>'}</tbody></table></div></div></section>`;
}

function agentCard(agent) {
  const d = agent.disk || {};
  const m = agent.memory || {};
  const r = agent.replication || null;
  const hitDenom = (m.s3_fifo_hits_total || 0) + (m.s3_fifo_misses_total || 0);
  const hitRate = hitDenom > 0 ? `${(((m.s3_fifo_hits_total || 0) * 100) / hitDenom).toFixed(1)}%` : '—';
  const cordonAction = agent.node_state === 'cordoned' ? 'node_uncordon' : 'node_cordon';
  const cordonLabel = agent.node_state === 'cordoned' ? 'Uncordon' : 'Cordon';
  const replSection = r
    ? `<div class="agent-metrics-block"><h4>Replication &amp; EC</h4><div class="key-values">
        <div><span>Role / Term</span><strong class="mono">${e(r.role)} · T${e(r.term)}${r.fenced ? ' (fenced)' : ''}</strong></div>
        <div><span>Committed / Applied</span><strong class="mono">${e(number(r.committed_order))} / ${e(number(r.applied_order))}</strong></div>
        <div><span>EC Shards / Manifests</span><strong class="mono">${e(number(r.local_shards))} (${byteText(r.local_shard_bytes)}) · ${e(number(r.stripe_manifests))} stripes</strong></div>
        <div><span>Last Reconcile</span><strong class="mono">${r.last_reconcile ? `scanned ${e(r.last_reconcile.stripes_scanned)}, repaired ${e(r.last_reconcile.stripes_repaired)}${r.last_reconcile.brake_triggered ? ` · brake: ${e(r.last_reconcile.brake_triggered)}` : ''}` : '—'}</strong></div>
      </div></div>`
    : '';
  return `<article class="panel agent-card" data-agent="${e(agent.node_id)}">
    <div class="panel-heading"><div><h3>${e(agent.node_id)}</h3><small class="mono">${e(agent.rpc_addr)}${agent.rack ? ` · ${e(agent.rack)}` : ''}</small></div>${badge(agent.node_state || 'active')}</div>
    <div class="panel-body">
      <div class="agent-metrics-block"><h4>Disk &amp; Segment GC</h4><div class="key-values">
        <div><span>Committed / Capacity</span><strong class="mono">${byteText(d.committed_bytes)} / ${byteText(d.capacity_bytes)}</strong></div>
        <div><span>Reusable / Pending free</span><strong class="mono">${byteText(d.reusable_bytes)} · ${e(number(d.pending_free_segments))} segs</strong></div>
        <div><span>Oldest pinned snapshot</span><strong class="mono">${e(number(d.oldest_pinned_snapshot_age_secs))}s</strong></div>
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
        ${r ? `<button class="button secondary" type="button" data-cluster-op="repl_reconcile" data-target="${e(agent.node_id)}">Reconcile EC</button>` : ''}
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
    <section class="cluster-agents"><div class="section-toolbar"><h2>Storage agents (${agents.length})</h2><span class="muted">Aggregated live telemetry</span></div>${agents.length ? `<div class="agent-grid">${agents.map(agentCard).join('')}</div>` : '<div class="panel"><div class="empty-state">No storage agents connected</div></div>'}</section>
    ${auditPanel(audit)}
  </div>`;
}
