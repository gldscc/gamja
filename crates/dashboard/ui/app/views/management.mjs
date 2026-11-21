import { byteText, escapeHtml as e, badge } from '../format.mjs';
const candidateLabels = {
  new_image_path: 'New image path',
  active_member: 'Active member',
  matching_member: 'Matching identity · verify before reconnecting',
  inactive_member: 'Existing Pool member · unavailable for initialization',
  foreign_pool: 'Belongs to another Pool',
  pending_transfer: 'Transfer record · exact retry only',
  retired: 'Retired member',
  nonblank: 'Data detected',
  unverified_device: 'Raw device · full blank check required',
  unverified_image: 'Existing image · full blank check required',
  unavailable: 'Unavailable or unrecognized',
};
function eligibleCandidates(s, action) {
  const eligible = action === 'replace'
    ? ['new_image_path', 'unverified_device', 'unverified_image', 'pending_transfer']
    : ['new_image_path', 'unverified_device'];
  return (s.candidates || []).flatMap((path, index) => {
    if (s.devices.some((d) => d.path === path)) return [];
    const state = s.candidate_states?.[index];
    return !state || eligible.includes(state) ? [{ path, index, state }] : [];
  });
}
export function inventory(s) {
  const approved = s.candidates || [];
  const discovered = s.unapproved_devices || [];
  if (!approved.length && !discovered.length) return '';
  const row = (path, status) => `<div><span class="mono">${e(path)}</span><strong>${e(status)}</strong></div>`;
  return `<section class="panel management-panel device-discovery"><div class="panel-heading"><h2>Device discovery</h2></div><div class="panel-body"><p class="muted">Configured paths are inspected without writing. Unapproved devices are listed without opening the media.</p><div class="key-values">${approved.map((path, index) => row(path, candidateLabels[s.candidate_states?.[index]] || 'Unverified')).join('')}${discovered.map((path) => row(path, 'Discovered · approval required')).join('')}</div></div></section>`;
}
export function management(s) {
  const enabled = new Set(s.management || []);
  enabled.delete('plan_placement');
  if (!enabled.size) return '';
  const busy = s.jobs.some((j) => j.state === 'running');
  const action = (name, label) =>
    enabled.has(name)
      ? `<button class="button secondary" data-manage="${name}" ${busy || (['join', 'replace'].includes(name) && !eligibleCandidates(s, name).length) || (name === 'remove' && s.devices.every((d) => d.id === 0)) ? 'disabled' : ''}>${label}</button>`
      : '';
  const group = (title, actions) => actions
    ? `<div class="operations-group"><h3>${title}</h3><div class="management-actions">${actions}</div></div>` : '';
  const devices = action('join', 'Add device') + action('grow', 'Expand device')
    + action('replace', 'Replace device') + action('remove', 'Remove device');
  const owner = action('restart', 'Restart owner') + action('drain', 'Drain owner')
    + action('handoff', 'Prepare handoff');
  return `<section class="panel management-panel"><div class="panel-heading"><h2>Maintenance</h2><a class="text-button" href="#/admin/activity">Operation history</a></div><div class="panel-body">${group('Devices', devices)}${group('Owner lifecycle', owner)}${group('Capacity', action('analyze', 'Analyze capacity'))}</div></section>`;
}

export function operations(s, state = {}) {
  const id = s.volume.id;
  const ready = /^[0-9a-f]{32}$/i.test(id || '');
  const pin = ready ? `<section class="panel"><div class="panel-heading"><h2>Reconnect this Pool</h2></div><div class="panel-body"><p>Keep the existing claim and pin this Pool UUID when reinstalling.</p><p class="mono">${e(id)}</p><div class="management-actions"><button class="button secondary" data-copy-pool="helm">Copy Helm values</button><button class="button secondary" data-copy-pool>Copy native setting</button></div></div></section>` : '';
  const planner = (s.management || []).includes('plan_placement') ? placementPreview(state) : '';
  return `<div class="operations-layout">${management(s)}${pin}${planner}</div>`;
}

function placementPreview(state) {
  const rows = (state.placement?.changes || []).slice(0, 50);
  const output = state.placement ? `<div class="placement-results"><div class="section-toolbar"><strong>${state.placement.changes.length} planned changes</strong><button class="button secondary" type="button" data-download-placement>Download plan JSON</button></div>${rows.length ? `<div class="placement-table"><table><thead><tr><th>Resource</th><th>Current Pool</th><th>Destination</th><th>Reserved</th></tr></thead><tbody>${rows.map((c) => `<tr><td><strong>${e(c.id.resource)}</strong><br><small>${e(c.id.protocol.toUpperCase())} · shard ${e(c.id.shard)}</small></td><td><span class="mono">${e(c.source?.pool || 'New')}</span></td><td><strong>${e(c.target_node)}</strong><br><span class="mono">${e(c.target.pool)}</span></td><td>${Number.isSafeInteger(c.bytes) ? byteText(c.bytes) : 'See JSON'}</td></tr>`).join('')}</tbody></table></div>` : ''}${state.placement.changes.length > rows.length ? '<p class="muted">The download includes all changes.</p>' : ''}</div>` : '';
  return `<section class="panel placement-panel"><div class="panel-heading"><h2>Placement preview</h2></div><div class="panel-body"><p>Preview capacity assignments and drain moves for S3, NFS and Block. Applying the plan requires an approved inventory and the operator CLI.</p><form id="placement-form" class="placement-form"><label for="placement-file">Inventory JSON · up to 64 KiB</label><div><input id="placement-file" type="file" accept=".json,application/json" required /><button class="button secondary" type="submit" ${state.placementBusy ? 'disabled' : ''}>${state.placementBusy ? 'Planning…' : 'Preview placement'}</button><button class="text-button" type="button" data-placement-example>Download example</button></div></form><p class="operation-warning" role="status" ${state.placementError ? '' : 'hidden'}>${e(state.placementError || '')}</p>${output}</div></section>`;
}
export function analysis(s) {
  const a = s.analysis;
  if (!a && !(s.management || []).includes('analyze')) return '';
  if (!a)
    return '<section class="panel analysis-panel"><div class="panel-heading"><h2>Capacity analysis</h2></div><div class="empty-state">Run Analyze capacity to measure allocation and catalog totals.</div></section>';
  const ratio = (n, d) => (d > 0 ? `${(n / d).toFixed(2)}×` : '—');
  const rows = [
    ['Allocated extents', byteText(a.allocated_extent_bytes)],
    ['Reusable extents', byteText(a.reusable_extent_bytes)],
    ['Unallocated extents', byteText(a.unallocated_extent_bytes)],
    ['Reserved control areas', byteText(a.reserved_bytes)],
    ['Referenced logical bytes', byteText(a.referenced_logical_bytes)],
    ['Unique logical bytes', byteText(a.unique_logical_bytes)],
    ['Stored payload', byteText(a.stored_payload_bytes)],
    ['Blob metadata records', byteText(a.metadata_record_bytes)],
    ['Catalog compression', ratio(a.unique_logical_bytes, a.stored_payload_bytes)],
    ['Catalog deduplication', ratio(a.referenced_logical_bytes, a.unique_logical_bytes)],
  ];
  return `<section class="panel analysis-panel"><div class="panel-heading"><h2>Capacity analysis</h2>${badge(a.generation === s.volume.generation ? 'current' : 'historical')}</div><div class="panel-body"><div class="key-values">${rows.map(([k, v]) => `<div><span>${k}</span><strong>${e(v)}</strong></div>`).join('')}</div><p class="muted">${e(new Date(a.captured_at_ms).toISOString())} · Generation ${e(a.generation)}<br>Catalog totals include retained and pending data. Metadata record sizes exclude tree and page overhead.</p></div></section>`;
}
export function operationFields(s, name) {
  const devices = (includeControl = true) =>
    `<label for="operation-device">Device</label><select id="operation-device" name="device">${s.devices
      .filter((d) => includeControl || d.id !== 0)
      .map(
        (d) =>
          `<option value="${d.id}">device-${d.id} · ${e(d.kind)} · ${byteText(d.capacity_bytes)}</option>`,
      )
      .join('')}</select>`;
  const candidates = `<label for="operation-candidate">Configured candidate</label><select id="operation-candidate" name="candidate">${eligibleCandidates(s, name).map(({ path, index }) => `<option value="${index}">${e(path)}</option>`).join('')}</select>`;
  const capacity = `<label for="operation-capacity">New image capacity (MiB, optional)</label><input id="operation-capacity" name="capacity" type="number" min="1" step="1" />`;
  if (name === 'grow')
    return `${devices()}<label for="operation-capacity">Image capacity (MiB)</label><input id="operation-capacity" name="capacity" type="number" min="1" step="1" /><p class="muted">Raw devices adopt the capacity reported by the block device.</p>`;
  if (name === 'join')
    return `${candidates}${capacity}<p class="muted">A raw device must pass a full blank check. The check may take time. A new image requires a capacity.</p>`;
  if (name === 'replace')
    return `${devices()}${candidates}${capacity}<p class="operation-warning">Drains the owner, verifies the copy, fences the source and restarts automatically. The target must fit the source and be new, entirely blank, or part of this exact pending transfer.</p>`;
  if (name === 'remove')
    return `${devices(false)}<p class="operation-warning">Evacuates indexed payload and metadata, removes the member and restarts automatically. Spare destination extents are required. Control device0 requires replacement.</p>`;
  if (name === 'restart')
    return '<p class="operation-warning">Drains requests and starts a fresh owner process automatically. The console reconnects when it is ready.</p>';
  return `<p class="operation-warning">This stops the owner and disconnects the console.${name === 'handoff' ? ' The handoff token is saved privately beside the control socket after successful shutdown.' : ''}</p>`;
}
