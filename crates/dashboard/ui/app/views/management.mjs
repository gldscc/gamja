import { byteText, escapeHtml as e, badge } from '../format.mjs';
export function management(s) {
  const enabled = new Set(s.management || []);
  if (!enabled.size) return '';
  const busy = s.jobs.some((j) => j.state === 'running');
  const availableCandidate = (s.candidates || []).some(
    (path) => !s.devices.some((d) => d.path === path),
  );
  const action = (name, label) =>
    enabled.has(name)
      ? `<button class="button secondary" data-manage="${name}" ${busy || (['join', 'replace'].includes(name) && !availableCandidate) || (name === 'remove' && s.devices.every((d) => d.id === 0)) ? 'disabled' : ''}>${label}</button>`
      : '';
  return `<section class="panel management-panel"><div class="panel-heading"><h2>Operations</h2></div><div class="panel-body"><div class="management-actions">${action('analyze', 'Analyze capacity')}${action('join', 'Add device')}${action('grow', 'Expand device')}${action('replace', 'Replace device')}${action('remove', 'Remove device')}${action('restart', 'Restart owner')}${action('drain', 'Drain owner')}${action('handoff', 'Prepare handoff')}</div></div></section>`;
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
  const candidates = `<label for="operation-candidate">Configured candidate</label><select id="operation-candidate" name="candidate">${(s.candidates || []).map((p, i) => (s.devices.some((d) => d.path === p) ? '' : `<option value="${i}">${e(p)}</option>`)).join('')}</select>`;
  const capacity = `<label for="operation-capacity">New image capacity (MiB, optional)</label><input id="operation-capacity" name="capacity" type="number" min="1" step="1" />`;
  if (name === 'grow')
    return `${devices()}<label for="operation-capacity">Image capacity (MiB)</label><input id="operation-capacity" name="capacity" type="number" min="1" step="1" /><p class="muted">Raw devices adopt the capacity reported by the block device.</p>`;
  if (name === 'join')
    return `${candidates}${capacity}<p class="muted">Leave capacity empty for a raw block device. Its reserved control area must be blank.</p>`;
  if (name === 'replace')
    return `${devices()}${candidates}${capacity}<p class="operation-warning">Drains the owner, verifies the copy, fences the source and restarts automatically. The target must be at least as large as the registered source. Raw targets require a blank control area.</p>`;
  if (name === 'remove')
    return `${devices(false)}<p class="operation-warning">Evacuates indexed payload and metadata, removes the member and restarts automatically. Spare destination extents are required. Control device0 requires replacement.</p>`;
  if (name === 'restart')
    return '<p class="operation-warning">Drains requests and starts a fresh owner process automatically. The console reconnects when it is ready.</p>';
  return `<p class="operation-warning">This stops the owner and disconnects the console.${name === 'handoff' ? ' The handoff token is saved privately beside the control socket after successful shutdown.' : ''}</p>`;
}
