import { byteText, escapeHtml as e, badge } from '../format.mjs';
import { t } from '../i18n.mjs';
import { actionPicker, foldPanel, keyValueList } from './primitives.mjs';

function candidateLabel(state) {
  return state ? t(`pool.candidate.${state}`, t('pool.candidate.unverified')) : t('pool.candidate.unverified');
}

function eligibleCandidates(s, action) {
  const eligible =
    action === 'replace'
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
  const rows = [
    ...approved.map((path, index) => [path, e(candidateLabel(s.candidate_states?.[index])), { monoLabel: true }]),
    ...discovered.map((path) => [path, e(t('pool.candidate.discovered')), { monoLabel: true }]),
  ];
  return foldPanel({
    summaryLeft: e(t('pool.discovery')),
    summaryRight: `<span class="mono muted">${rows.length}</span>`,
    bodyHtml: `<p class="muted">${e(t('pool.discovery_note'))}</p>${keyValueList(rows)}`,
    className: 'cluster-fold management-panel device-discovery',
    open: false,
  });
}

const OP_TIPS = {
  analyze: 'op.analyze.tip',
  join: 'op.join.tip',
  grow: 'op.grow.tip',
  replace: 'op.replace.tip',
  remove: 'op.remove.tip',
  restart: 'op.restart.tip',
  drain: 'op.drain.tip',
  handoff: 'op.handoff.tip',
};

export function management(s) {
  const enabled = new Set(s.management || []);
  enabled.delete('plan_placement');
  if (!enabled.size) return '';
  const busy = s.jobs.some((j) => j.state === 'running');
  const groupsSpec = [
    { labelKey: 'op.capacity', items: [['analyze', 'op.analyze']], caution: false },
    {
      labelKey: 'op.devices',
      items: [
        ['join', 'op.join'],
        ['grow', 'op.grow'],
        ['replace', 'op.replace'],
        ['remove', 'op.remove'],
      ],
      caution: false,
    },
    {
      labelKey: 'op.owner',
      items: [
        ['restart', 'op.restart'],
        ['drain', 'op.drain'],
        ['handoff', 'op.handoff'],
      ],
      caution: true,
    },
  ];
  const entries = [];
  for (const g of groupsSpec) {
    for (const [name, key] of g.items) {
      if (!enabled.has(name)) continue;
      const disabled =
        busy ||
        (['join', 'replace'].includes(name) && !eligibleCandidates(s, name).length) ||
        (name === 'remove' && s.devices.every((d) => d.id === 0));
      entries.push({ group: g.labelKey, name, key, disabled, tip: t(OP_TIPS[name] || '') });
    }
  }
  const defaultEntry = entries.find((item) => !item.disabled) || entries[0];
  const optgroups = groupsSpec.map((g) => ({
    label: t(g.labelKey),
    caution: g.caution,
    options: entries
      .filter((item) => item.group === g.labelKey)
      .map((item) => ({
        value: item.name,
        label: t(item.key),
        attrs: `data-manage="${item.name}"`,
        disabled: item.disabled,
        selected: item === defaultEntry,
        tip: item.tip,
      })),
  }));
  const pickerHtml = actionPicker({
    selectId: 'management-action-select',
    selectAttr: 'data-manage-select',
    selectAriaLabel: t('op.select_action'),
    optgroups,
    runAttr: 'data-manage-run',
    runLabel: t('op.run'),
    runPrimary: true,
    runDisabled: !defaultEntry || defaultEntry.disabled,
    runTip: defaultEntry?.tip || '',
    hintId: 'management-action-hint',
    hintText: defaultEntry?.tip || '',
  });
  return `<section class="panel management-panel"><div class="panel-heading"><h2>${e(t('op.maintenance'))}</h2><a class="text-button" href="#/admin/activity">${e(t('op.history'))}</a></div><div class="panel-body">${pickerHtml}</div></section>`;
}

export function operations(s, state = {}) {
  const id = s.volume.id;
  const ready = /^[0-9a-f]{32}$/i.test(id || '');
  const pin = ready
    ? `<section class="panel"><div class="panel-heading"><h2>${e(t('op.reconnect'))}</h2></div><div class="panel-body"><p class="mono">${e(id)}</p>${actionPicker({
        selectId: 'reconnect-format',
        selectAriaLabel: t('op.reconnect'),
        optgroups: [
          {
            label: '',
            options: [
              {
                value: 'helm',
                label: t('op.copy_helm'),
                attrs: 'data-copy-pool="helm"',
                tip: t('op.copy_helm.tip'),
              },
              {
                value: 'native',
                label: t('op.copy_native'),
                attrs: 'data-copy-pool="native"',
                tip: t('op.copy_native.tip'),
              },
            ],
          },
        ],
        runAttr: 'data-copy-pool-run',
        runLabel: t('op.copy'),
        runTip: t('op.copy_helm.tip'),
      })}</div></section>`
    : '';
  const planner = (s.management || []).includes('plan_placement') ? placementPreview(state) : '';
  return `<div class="operations-layout">${management(s)}${pin}${planner}</div>`;
}

function placementPreview(state) {
  const rows = (state.placement?.changes || []).slice(0, 50);
  const preset = state.placementPreset || 'current';
  const output = state.placement
    ? `<div class="placement-results"><div class="section-toolbar"><strong>${state.placement.changes.length} ${e(t('pool.placement.planned_changes'))}</strong><button class="button secondary" type="button" data-download-placement>${e(t('op.placement.download'))}</button></div>${
        rows.length
          ? `<div class="placement-table"><table><thead><tr><th>${e(t('pool.placement.resource'))}</th><th>${e(t('pool.placement.current_pool'))}</th><th>${e(t('pool.placement.destination'))}</th><th>${e(t('pool.placement.reserved'))}</th></tr></thead><tbody>${rows
              .map(
                (c) =>
                  `<tr><td><strong>${e(c.id.resource)}</strong><br><small>${e(c.id.protocol.toUpperCase())} · shard ${e(c.id.shard)}</small></td><td><span class="mono">${e(c.source?.pool || t('pool.placement.new'))}</span></td><td><strong>${e(c.target_node)}</strong><br><span class="mono">${e(c.target.pool)}</span></td><td>${Number.isSafeInteger(c.bytes) ? byteText(c.bytes) : e(t('pool.placement.see_json'))}</td></tr>`,
              )
              .join('')}</tbody></table></div>`
          : ''
      }${state.placement.changes.length > rows.length ? `<p class="muted">${e(t('pool.placement.more_note'))}</p>` : ''}</div>`
    : '';
  return `<section class="panel placement-panel"><div class="panel-heading"><h2>${e(t('op.placement'))}</h2></div><div class="panel-body"><form id="placement-form" class="placement-form"><label for="placement-preset">${e(t('op.placement.preset'))}</label><select id="placement-preset"><option value="current"${preset === 'current' ? ' selected' : ''}>${e(t('op.placement.preset.current'))}</option><option value="sample"${preset === 'sample' ? ' selected' : ''}>${e(t('op.placement.preset.sample'))}</option><option value="file"${preset === 'file' ? ' selected' : ''}>${e(t('op.placement.preset.file'))}</option></select><div id="placement-file-row"${preset === 'file' ? '' : ' hidden'}><input id="placement-file" type="file" accept=".json,application/json" /></div><div><button class="button secondary" type="submit" data-tooltip="${e(t('op.placement.tip'))}" ${state.placementBusy ? 'disabled' : ''}>${state.placementBusy ? e(t('pool.placement.planning')) : e(t('op.placement.run'))}</button><button class="text-button" type="button" data-placement-example>${e(t('op.placement.example'))}</button></div></form><p class="operation-warning" role="status" ${state.placementError ? '' : 'hidden'}>${e(state.placementError || '')}</p>${output}</div></section>`;
}

export function analysis(s) {
  const a = s.analysis;
  if (!a && !(s.management || []).includes('analyze')) return '';
  if (!a)
    return `<section class="panel analysis-panel"><div class="panel-heading"><h2>${e(t('pool.analysis'))}</h2></div><div class="empty-state">${e(t('pool.analysis_empty'))}</div></section>`;
  const ratio = (n, d) => (d > 0 ? `${(n / d).toFixed(2)}×` : '—');
  const rows = [
    [t('pool.analysis.allocated'), byteText(a.allocated_extent_bytes), { mono: true }],
    [t('pool.analysis.reusable'), byteText(a.reusable_extent_bytes), { mono: true }],
    [t('pool.analysis.unallocated'), byteText(a.unallocated_extent_bytes), { mono: true }],
    [t('pool.analysis.reserved'), byteText(a.reserved_bytes), { mono: true }],
    [t('pool.analysis.referenced'), byteText(a.referenced_logical_bytes), { mono: true }],
    [t('pool.analysis.unique'), byteText(a.unique_logical_bytes), { mono: true }],
    [t('pool.analysis.stored'), byteText(a.stored_payload_bytes), { mono: true }],
    [t('pool.analysis.metadata'), byteText(a.metadata_record_bytes), { mono: true }],
    [t('pool.analysis.compression'), e(ratio(a.unique_logical_bytes, a.stored_payload_bytes)), { mono: true }],
    [t('pool.analysis.dedup'), e(ratio(a.referenced_logical_bytes, a.unique_logical_bytes)), { mono: true }],
  ];
  return foldPanel({
    summaryLeft: e(t('pool.analysis')),
    summaryRight: badge(a.generation === s.volume.generation ? 'current' : 'historical'),
    bodyHtml: `${keyValueList(rows)}<p class="muted">${e(new Date(a.captured_at_ms).toISOString())} · ${e(t('overview.generation'))} ${e(a.generation)}<br>${e(t('pool.analysis.note'))}</p>`,
    className: 'cluster-fold analysis-panel',
    open: false,
  });
}

export function operationFields(s, name) {
  const devices = (includeControl = true) =>
    `<label for="operation-device">${e(t('op.device'))}</label><select id="operation-device" name="device">${s.devices
      .filter((d) => includeControl || d.id !== 0)
      .map(
        (d) =>
          `<option value="${d.id}">device-${d.id} · ${e(d.kind)} · ${byteText(d.capacity_bytes)}</option>`,
      )
      .join('')}</select>`;
  const candidates = `<label for="operation-candidate">${e(t('op.candidate'))}</label><select id="operation-candidate" name="candidate">${eligibleCandidates(s, name).map(({ path, index }) => `<option value="${index}">${e(path)}</option>`).join('')}</select>`;
  const capacityPresets = [256, 512, 1024, 4096, 16384, 65536]
    .map((mib) => `<option value="${mib}">${mib >= 1024 ? `${mib / 1024} GiB` : `${mib} MiB`}</option>`)
    .join('');
  const capacity = `<label for="operation-capacity">${e(t('op.size'))}</label><select id="operation-capacity" name="capacity"><option value="">${e(t('op.size.auto'))}</option>${capacityPresets}</select>`;
  if (name === 'grow')
    return `${devices()}<label for="operation-capacity">${e(t('op.size'))}</label><select id="operation-capacity" name="capacity">${capacityPresets}</select><p class="muted">${e(t('op.grow.note'))}</p>`;
  if (name === 'join')
    return `${candidates}${capacity}<p class="muted">${e(t('op.join.note'))}</p>`;
  if (name === 'replace')
    return `${devices()}${candidates}${capacity}<p class="operation-warning">${e(t('op.replace.note'))}</p>`;
  if (name === 'remove')
    return `${devices(false)}<p class="operation-warning">${e(t('op.remove.note'))}</p>`;
  if (name === 'drain')
    return `<p>${e(t('op.drain.note'))}</p>`;
  if (name === 'handoff')
    return `<p class="operation-warning">${e(t('op.handoff.note'))}</p>`;
  if (name === 'restart')
    return `<p>${e(t('op.restart.note'))}</p>`;
  return '';
}
