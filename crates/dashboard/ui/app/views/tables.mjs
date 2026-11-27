import { badge, byteText, escapeHtml as e, number } from '../format.mjs';
import { pageWindow, pagination } from '../controls/pagination.mjs';
import { t } from '../i18n.mjs';
import {
  detailPaneItem,
  keyValueList,
  masterDetail,
  masterRow,
  masterToolbar,
  summaryBar,
} from './primitives.mjs';

function formatOptNumber(val, digits = 0) {
  return typeof val === 'number' && Number.isFinite(val) ? number(val, digits) : '—';
}

function formatOptBytes(val) {
  return typeof val === 'number' && Number.isFinite(val) && val >= 0 ? byteText(val) : '—';
}

function formatRecall(ratio) {
  if (typeof ratio !== 'number' || !Number.isFinite(ratio)) return '—';
  const clamped = Math.max(0, Math.min(1, ratio));
  return `${number(clamped * 100, 1)}%`;
}

function formatTimestampUtc(ms) {
  if (typeof ms !== 'number' || !Number.isFinite(ms) || ms <= 0) return '—';
  return `${new Date(ms).toISOString().replace('T', ' ').slice(0, 19)} UTC`;
}

function formatKeySchema(pk, sk) {
  const pkText = pk ? `${pk.name} (${pk.kind})` : '—';
  return sk ? `${pkText} · ${sk.name} (${sk.kind})` : pkText;
}

function formatBoundary(hex, isEnd = false) {
  if (isEnd && (hex === null || hex === undefined)) return '+∞';
  if (!hex) return isEnd ? '+∞' : '-∞';
  return hex.length > 20 ? `${hex.slice(0, 20)}…` : hex;
}

function formatThroughput(rcu, wcu) {
  if (!rcu && !wcu) return t('tables.on_demand');
  return `${number(rcu)} RCU / ${number(wcu)} WCU`;
}

function tableSummaryStrip(tables, tm) {
  const totalPartitions = tables.reduce((acc, tbl) => acc + (Number(tbl.partition_count) || 0), 0);
  const ttlCount = tables.filter((tbl) => tbl.ttl_enabled).length;
  const sumOrNull = (field) => {
    const measured = tables
      .map((tbl) => tbl.metrics?.[field])
      .filter((v) => typeof v === 'number' && Number.isFinite(v));
    if (!measured.length) return null;
    return measured.reduce((a, b) => a + b, 0);
  };

  const itemsTotal = tm?.items_total ?? sumOrNull('item_count');
  const bytesTotal = tm?.total_bytes ?? sumOrNull('total_bytes');
  const cdcLag = tm?.cdc_events_pending ?? sumOrNull('cdc_events_pending');
  const vectorSegs = tm?.vector_segments ?? null;
  const vectorSegBytes = tm?.vector_segment_bytes ?? null;
  const compacted = tm?.vector_compacted_delta_total ?? null;
  const recall = formatRecall(tm?.vector_recall_ratio);
  const nprobe = tm?.vector_nprobe;
  const oversample = tm?.vector_oversample;

  return summaryBar(
    [
      {
        label: t('tables.summary.tables'),
        valueHtml: `${e(number(tables.length))} <small class="muted">${e(t('tables.summary.tables_unit'))}</small>`,
        subHtml: `${e(number(totalPartitions))} ${e(t('tables.summary.partitions'))} · ${e(number(tm?.partition_splits_total ?? null))} ${e(t('tables.summary.splits'))}`,
      },
      {
        label: t('tables.summary.storage'),
        valueHtml: e(formatOptBytes(bytesTotal)),
        subHtml: `${e(formatOptNumber(itemsTotal))} ${e(t('tables.summary.items'))} · ${e(formatOptNumber(tm?.read_ops_total ?? sumOrNull('read_ops_total')))}R / ${e(formatOptNumber(tm?.write_ops_total ?? sumOrNull('write_ops_total')))}W`,
      },
      {
        label: t('tables.summary.vectors'),
        valueHtml: `${e(formatOptNumber(vectorSegs))} <small class="muted">${e(t('tables.summary.segments'))}</small>`,
        subHtml: `${e(formatOptBytes(vectorSegBytes))} · ${e(t('tables.summary.recall'))} ${e(recall)} · ${e(formatOptNumber(compacted))} ${e(t('tables.summary.compacted'))}${typeof nprobe === 'number' ? ` · nprobe=${e(number(nprobe))}` : ''}${typeof oversample === 'number' ? `/${e(number(oversample))}x` : ''}`,
      },
      {
        label: t('tables.summary.ttl_gsi'),
        valueHtml: `${e(formatOptNumber(cdcLag))} <small class="muted">${e(t('tables.summary.cdc_lag'))}</small>`,
        subHtml: `${e(number(ttlCount))} ${e(t('tables.summary.ttl_tables'))}`,
      },
    ],
    'cluster-summary-bar',
  );
}

function secondaryIndexesSection(tbl) {
  const indexes = Array.isArray(tbl.secondary_indexes) ? tbl.secondary_indexes : [];
  if (!indexes.length) return '';
  const rows = indexes
    .map((idx) => {
      const schemaText = idx.partition_key
        ? formatKeySchema(idx.partition_key, idx.sort_key)
        : formatKeySchema(tbl.partition_key, idx.sort_key);
      return `<tr>
        <td><strong>${e(idx.name)}</strong></td>
        <td>${badge(idx.kind)}</td>
        <td class="mono">${e(schemaText)}</td>
        <td class="mono">${e(idx.projection)}</td>
        <td class="mono">${idx.kind === 'GSI' ? e(formatOptNumber(tbl.metrics?.cdc_events_pending)) : '0'}</td>
      </tr>`;
    })
    .join('');
  return `<div class="agent-metrics-block">
    <h4>${e(t('tables.secondary_indexes'))} (${indexes.length})</h4>
    <div class="table-wrap"><table><thead><tr><th>${e(t('tables.th.index'))}</th><th>${e(t('tables.th.kind'))}</th><th>${e(t('tables.th.keys'))}</th><th>${e(t('tables.th.projection'))}</th><th>${e(t('tables.th.lag'))}</th></tr></thead><tbody>${rows}</tbody></table></div>
  </div>`;
}

function partitionsSection(tbl) {
  const parts = Array.isArray(tbl.partitions) ? tbl.partitions : [];
  const rows = parts
    .map((p) => {
      const rangeText = `[${formatBoundary(p.start_key_hex, false)}, ${formatBoundary(p.end_key_hex, true)})`;
      return `<tr>
        <td class="mono">#${e(number(p.partition_id))}</td>
        <td class="mono">e${e(number(p.epoch))}</td>
        <td class="mono">${e(String(p.group_id || '').slice(0, 12))}…</td>
        <td class="mono">${e(rangeText)}</td>
        <td><button class="button secondary" type="button" data-cluster-op="table_split_partition" data-table="${e(tbl.name)}" data-partition-id="${e(p.partition_id)}" data-expected-epoch="${e(tbl.directory_epoch)}" data-tooltip="${e(t('cluster.table_split.tip'))}">${e(t('tables.split'))}</button></td>
      </tr>`;
    })
    .join('');
  return `<div class="agent-metrics-block">
    <h4>${e(t('tables.partitions'))} (${e(number(tbl.partition_count ?? parts.length))} · epoch ${e(number(tbl.directory_epoch))})</h4>
    <div class="table-wrap"><table><thead><tr><th>${e(t('tables.th.partition'))}</th><th>${e(t('tables.th.epoch'))}</th><th>${e(t('tables.th.replica_group'))}</th><th>${e(t('tables.th.range'))}</th><th>${e(t('cluster.th.action'))}</th></tr></thead><tbody>${rows || `<tr><td colspan="5"><div class="empty-state">${e(t('tables.no_partitions'))}</div></td></tr>`}</tbody></table></div>
  </div>`;
}

function vectorIndexesSection(tbl, tm) {
  const vecs = Array.isArray(tbl.vector_indexes) ? tbl.vector_indexes : [];
  if (!vecs.length) return '';
  const rows = vecs
    .map(
      (v) => `<tr>
        <td><strong>${e(v.name)}</strong></td>
        <td class="mono">${e(v.vector_attr)}</td>
        <td class="mono">${e(number(v.dimension))}</td>
        <td>${badge(v.metric)}</td>
        <td class="mono">${e(v.quantization)}</td>
        <td class="mono">${e(number(v.nlist))}</td>
        <td><button class="button secondary" type="button" data-cluster-op="table_compact_vectors" data-table="${e(tbl.name)}" data-index-name="${e(v.name)}" data-tooltip="${e(t('cluster.table_compact.tip'))}">${e(t('tables.compact'))}</button></td>
      </tr>`,
    )
    .join('');
  const vecStats = keyValueList([
    [
      t('tables.kv.vector_queries'),
      `${e(formatOptNumber(tbl.metrics?.vector_queries_total ?? tm?.vector_queries_total))} (${e(formatOptNumber(tm?.vector_query_errors_total))} err)`,
      { mono: true },
    ],
    [t('tables.kv.vector_recall'), e(formatRecall(tm?.vector_recall_ratio)), { mono: true }],
    [
      t('tables.kv.vector_segments'),
      `${e(formatOptNumber(tm?.vector_segments))} (${e(formatOptBytes(tm?.vector_segment_bytes))})`,
      { mono: true },
    ],
    [
      t('tables.kv.vector_compacted'),
      e(formatOptNumber(tm?.vector_compacted_delta_total)),
      { mono: true },
    ],
    [
      t('tables.kv.vector_probe'),
      `${e(formatOptNumber(tm?.vector_nprobe))} / ${e(formatOptNumber(tm?.vector_oversample))}`,
      { mono: true },
    ],
    [
      t('tables.kv.spfresh_splits_merges'),
      `${e(formatOptNumber(tm?.vector_spfresh_splits_total))} / ${e(formatOptNumber(tm?.vector_spfresh_merges_total))}`,
      { mono: true },
    ],
    [
      t('tables.kv.hot_extent_bytes'),
      e(formatOptBytes(tm?.vector_hot_extent_bytes)),
      { mono: true },
    ],
    [
      t('tables.kv.cold_lrc_bytes'),
      `${e(formatOptBytes(tm?.vector_cold_lrc_segment_bytes))} / ${e(formatOptBytes(tm?.vector_cold_lrc_range_bytes_total))}`,
      { mono: true },
    ],
    [
      t('tables.kv.cold_cache'),
      `${e(formatOptNumber(tm?.vector_cold_cache_hits_total))} / ${e(formatOptNumber(tm?.vector_cold_cache_misses_total))}`,
      { mono: true },
    ],
    [
      t('tables.kv.rabitq4_fastscan'),
      e(formatOptNumber(tm?.vector_rabitq4_fastscan_queries_total)),
      { mono: true },
    ],
  ]);
  return `<div class="agent-metrics-block">
    <h4>${e(t('tables.vector_indexes'))} (${vecs.length})</h4>
    ${vecStats}
    <div class="table-wrap"><table><thead><tr><th>${e(t('tables.th.index'))}</th><th>${e(t('tables.th.attribute'))}</th><th>${e(t('tables.th.dim'))}</th><th>${e(t('tables.th.metric'))}</th><th>${e(t('tables.th.quantization'))}</th><th>${e(t('tables.th.nlist'))}</th><th>${e(t('cluster.th.action'))}</th></tr></thead><tbody>${rows}</tbody></table></div>
  </div>`;
}

function formatQuantizationOrMetricBadge(val) {
  return badge(val);
}

function formatSparseMetricLabel(s) {
  if (s.metric === 'BM25' && (s.k1_millis || s.b_millis)) {
    const k1 = ((Number(s.k1_millis) || 1200) / 1000).toFixed(2);
    const b = ((Number(s.b_millis) || 750) / 1000).toFixed(2);
    return `BM25 (k1=${k1}, b=${b})`;
  }
  return s.metric || 'BM25';
}

function sparseIndexesSection(tbl) {
  const list = Array.isArray(tbl.sparse_indexes) ? tbl.sparse_indexes : [];
  if (!list.length) return '';
  const rows = list
    .map(
      (s) => `<tr>
        <td><strong>${e(s.name)}</strong></td>
        <td class="mono">${e(s.attribute)}</td>
        <td>${badge(formatSparseMetricLabel(s))}</td>
        <td class="mono">${e(s.tokenizer)}</td>
      </tr>`,
    )
    .join('');
  return `<div class="agent-metrics-block">
    <h4>${e(t('tables.sparse_indexes'))} (${list.length})</h4>
    <div class="table-wrap"><table><thead><tr><th>${e(t('tables.th.index'))}</th><th>${e(t('tables.th.attribute'))}</th><th>${e(t('tables.th.metric'))}</th><th>${e(t('tables.th.tokenizer'))}</th></tr></thead><tbody>${rows}</tbody></table></div>
  </div>`;
}

function payloadIndexesSection(tbl) {
  const list = Array.isArray(tbl.payload_indexes) ? tbl.payload_indexes : [];
  if (!list.length) return '';
  const rows = list
    .map(
      (p) => `<tr>
        <td><strong>${e(p.name)}</strong></td>
        <td class="mono">${e(p.attribute)}</td>
        <td>${formatQuantizationOrMetricBadge(p.field_type)}</td>
      </tr>`,
    )
    .join('');
  return `<div class="agent-metrics-block">
    <h4>${e(t('tables.payload_indexes'))} (${list.length})</h4>
    <div class="table-wrap"><table><thead><tr><th>${e(t('tables.th.index'))}</th><th>${e(t('tables.th.attribute'))}</th><th>${e(t('tables.th.field_type'))}</th></tr></thead><tbody>${rows}</tbody></table></div>
  </div>`;
}

function multiVectorIndexesSection(tbl) {
  const list = Array.isArray(tbl.multi_vector_indexes) ? tbl.multi_vector_indexes : [];
  if (!list.length) return '';
  const rows = list
    .map(
      (mv) => `<tr>
        <td><strong>${e(mv.name)}</strong></td>
        <td class="mono">${e(mv.attribute)}</td>
        <td class="mono">${e(number(mv.dimensions))}</td>
        <td>${badge(mv.metric)}</td>
        <td>${badge(mv.compression)}</td>
      </tr>`,
    )
    .join('');
  return `<div class="agent-metrics-block">
    <h4>${e(t('tables.multi_vector_indexes'))} (${list.length})</h4>
    <div class="table-wrap"><table><thead><tr><th>${e(t('tables.th.index'))}</th><th>${e(t('tables.th.attribute'))}</th><th>${e(t('tables.th.dim'))}</th><th>${e(t('tables.th.metric'))}</th><th>${e(t('tables.th.compression'))}</th></tr></thead><tbody>${rows}</tbody></table></div>
  </div>`;
}

function formatKeyScalar(scalar) {
  if (!scalar || typeof scalar !== 'object') return scalar == null ? '' : String(scalar);
  if ('String' in scalar) return String(scalar.String);
  if ('Number' in scalar) return String(scalar.Number);
  if ('Binary' in scalar) return `0x${Array.isArray(scalar.Binary) ? scalar.Binary.length : 0}B`;
  return JSON.stringify(scalar);
}

function formatTableKey(key) {
  if (!key || typeof key !== 'object') return '—';
  const pk = formatKeyScalar(key.pk ?? key.partition_key);
  const sk = key.sk ?? key.sort_key;
  return sk != null ? `${pk} · ${formatKeyScalar(sk)}` : pk || '—';
}

function formatAttrSummary(val) {
  if (val == null || typeof val !== 'object') return String(val ?? '—');
  if ('S' in val) return val.S;
  if ('N' in val) return val.N;
  if ('Bool' in val) return String(val.Bool);
  if ('Ss' in val && Array.isArray(val.Ss)) return `[${val.Ss.slice(0, 4).join(', ')}]`;
  if ('V' in val && Array.isArray(val.V)) return `[vec(${val.V.length})]`;
  if ('SV' in val && Array.isArray(val.SV)) return `[sparse(${val.SV.length})]`;
  if ('MV' in val && Array.isArray(val.MV)) return `[mv(${val.MV.length})]`;
  return JSON.stringify(val);
}

function formatItemPreview(item) {
  if (!item || typeof item !== 'object') return '—';
  const entries = Object.entries(item)
    .filter(([, v]) => !(v && typeof v === 'object' && ('V' in v || 'MV' in v)))
    .slice(0, 4)
    .map(([k, v]) => `${k}=${formatAttrSummary(v)}`);
  return entries.length ? entries.join(' · ') : '—';
}

function formatExecutionPlan(plan) {
  if (!plan) return '';
  const path = String(plan.execution_path || '');
  let label = path;
  let badgeKind = 'configured';
  if (path === 'PayloadPreFilterExact') {
    label = t('tables.wb.plan_pre_exact');
    badgeKind = 'ready';
  } else if (path === 'PostFilterIvfBitmap') {
    label = t('tables.wb.plan_post_ivf');
    badgeKind = 'warning';
  }
  const bps = Number(plan.selectivity_bps);
  const selText = Number.isFinite(bps) ? `${(bps / 100).toFixed(2)}% (${number(bps)} bps)` : '—';
  return `<div id="workbench-plan-info" class="workbench-plan-bar">
    ${keyValueList([
      [t('tables.wb.plan_path'), `${badge(badgeKind)} <span class="mono">${e(label)}</span>`],
      [t('tables.wb.plan_candidates'), e(formatOptNumber(plan.estimated_candidates)), { mono: true }],
      [t('tables.wb.plan_selectivity'), e(selText), { mono: true }],
    ])}
  </div>`;
}

function vectorWorkbenchPanel(tables, selectedName, state = {}) {
  const mode = state.workbenchMode === 'multivec' ? 'multivec' : 'hybrid';
  const targetName =
    tables.some((tbl) => tbl.name === state.workbenchTable) ? state.workbenchTable : selectedName || tables[0]?.name || '';
  const targetTable = tables.find((tbl) => tbl.name === targetName) || null;
  const denseOpts = [
    `<option value="">${e(t('tables.wb.none_option'))}</option>`,
    ...((targetTable?.vector_indexes || []).map(
      (v) =>
        `<option value="${e(v.name)}"${state.workbenchDenseIndex === v.name ? ' selected' : ''}>${e(v.name)} (${e(v.vector_attr)} · ${e(number(v.dimension))}d)</option>`,
    )),
  ].join('');
  const sparseOpts = [
    `<option value="">${e(t('tables.wb.none_option'))}</option>`,
    ...((targetTable?.sparse_indexes || []).map(
      (s) =>
        `<option value="${e(s.name)}"${state.workbenchSparseIndex === s.name ? ' selected' : ''}>${e(s.name)} (${e(s.attribute)} · ${e(s.metric)})</option>`,
    )),
  ].join('');
  const mvOpts = (targetTable?.multi_vector_indexes || [])
    .map(
      (mv) =>
        `<option value="${e(mv.name)}"${state.workbenchMultiVecIndex === mv.name ? ' selected' : ''}>${e(mv.name)} (${e(mv.attribute)} · ${e(number(mv.dimensions))}d)</option>`,
    )
    .join('');
  const payloadOpts = [
    `<option value="">${e(t('tables.wb.none_option'))}</option>`,
    ...((targetTable?.payload_indexes || []).map(
      (p) =>
        `<option value="${e(p.attribute)}"${state.workbenchPayloadAttr === p.attribute ? ' selected' : ''}>${e(p.attribute)} (${e(p.field_type)})</option>`,
    )),
  ].join('');
  const tableOpts = tables
    .map(
      (tbl) =>
        `<option value="${e(tbl.name)}"${tbl.name === targetName ? ' selected' : ''}>${e(tbl.name)}</option>`,
    )
    .join('');

  const modeFields =
    mode === 'multivec'
      ? `<div class="workbench-grid">
          <label><span>${e(t('tables.wb.multivec_index'))}</span><select id="wb-multivec-index">${mvOpts || `<option value="">${e(t('tables.wb.none_option'))}</option>`}</select></label>
          <label class="workbench-wide"><span>${e(t('tables.wb.multivec_vectors'))}</span><input id="wb-multivec-vectors" type="text" value="${e(state.workbenchMultiVec || '[[0.1, 0.2], [0.3, 0.4]]')}" autocomplete="off"></label>
        </div>`
      : `<div class="workbench-grid">
          <label><span>${e(t('tables.wb.dense_index'))}</span><select id="wb-dense-index">${denseOpts}</select></label>
          <label><span>${e(t('tables.wb.dense_vector'))}</span><input id="wb-dense-vector" type="text" value="${e(state.workbenchDenseVec || '')}" placeholder="0.1, 0.2, 0.3" autocomplete="off"></label>
          <label><span>${e(t('tables.wb.sparse_index'))}</span><select id="wb-sparse-index">${sparseOpts}</select></label>
          <label><span>${e(t('tables.wb.text_query'))}</span><input id="wb-text-query" type="text" value="${e(state.workbenchTextQuery || '')}" placeholder="nvme latency" autocomplete="off"></label>
          <label><span>${e(t('tables.wb.fusion'))}</span><select id="wb-fusion"><option value="rrf"${state.workbenchFusion !== 'weighted_linear' ? ' selected' : ''}>${e(t('tables.wb.fusion_rrf'))}</option><option value="weighted_linear"${state.workbenchFusion === 'weighted_linear' ? ' selected' : ''}>${e(t('tables.wb.fusion_linear'))}</option></select></label>
        </div>`;

  const payloadOp = state.workbenchPayloadOp || '';
  const payloadRow = `<div class="workbench-grid">
    <label><span>${e(t('tables.wb.payload_attr'))}</span><select id="wb-payload-attr">${payloadOpts}</select></label>
    <label><span>${e(t('tables.wb.payload_op'))}</span><select id="wb-payload-op">
      <option value=""${payloadOp === '' ? ' selected' : ''}>${e(t('tables.wb.payload_none'))}</option>
      <option value="eq"${payloadOp === 'eq' ? ' selected' : ''}>Eq</option>
      <option value="range"${payloadOp === 'range' ? ' selected' : ''}>Range</option>
      <option value="booleq"${payloadOp === 'booleq' ? ' selected' : ''}>BoolEq</option>
      <option value="tag"${payloadOp === 'tag' ? ' selected' : ''}>TagContainsAny</option>
    </select></label>
    <label><span>${e(t('tables.wb.payload_val'))}</span><input id="wb-payload-val" type="text" value="${e(state.workbenchPayloadVal || '')}" placeholder="acme / 100 / true" autocomplete="off"></label>
    <label><span>${e(t('tables.wb.payload_max'))}</span><input id="wb-payload-max" type="text" value="${e(state.workbenchPayloadMax || '')}" placeholder="500" autocomplete="off"></label>
  </div>`;

  let resultsHtml = `<p class="muted workbench-hint">${e(t('tables.wb.empty_hint'))}</p>`;
  if (state.workbenchError) {
    resultsHtml = `<p class="operation-warning">${e(state.workbenchError)}</p>`;
  } else if (state.workbenchResult) {
    const res = state.workbenchResult;
    const items = Array.isArray(res.items) ? res.items : [];
    const rowsHtml = items
      .map(
        (hit, idx) => `<tr>
          <td class="mono">#${idx + 1}</td>
          <td class="mono">${e(formatTableKey(hit.key))}</td>
          <td class="mono">${e(typeof hit.score === 'number' && Number.isFinite(hit.score) ? hit.score.toFixed(4) : '—')}</td>
          <td class="mono">${hit.dense_rank != null ? `#${e(number(hit.dense_rank))}` : '—'}</td>
          <td class="mono">${hit.sparse_rank != null ? `#${e(number(hit.sparse_rank))}` : '—'}</td>
          <td class="mono">${e(formatItemPreview(hit.item))}</td>
        </tr>`,
      )
      .join('');
    resultsHtml = `${formatExecutionPlan(res.plan)}
      <div class="table-wrap"><table><thead><tr><th>#</th><th>${e(t('tables.th.key'))}</th><th>${e(t('tables.th.score'))}</th><th>${e(t('tables.th.rank_dense'))}</th><th>${e(t('tables.th.rank_sparse'))}</th><th>${e(t('tables.th.attributes'))}</th></tr></thead><tbody>${rowsHtml || `<tr><td colspan="6"><div class="empty-state">${e(t('tables.wb.no_results'))}</div></td></tr>`}</tbody></table></div>`;
  }

  return `<article id="table-query-workbench" class="panel workbench-panel">
    <div class="panel-heading">
      <div>
        <h3>${e(t('tables.wb.title'))}</h3>
        <p>${e(t('tables.wb.subtitle'))}</p>
      </div>
      <div class="segmented" role="group" aria-label="${e(t('tables.wb.title'))}">
        <button type="button" data-wb-mode="hybrid" class="${mode === 'hybrid' ? 'active' : ''}" aria-pressed="${mode === 'hybrid'}">${e(t('tables.wb.mode_hybrid'))}</button>
        <button type="button" data-wb-mode="multivec" class="${mode === 'multivec' ? 'active' : ''}" aria-pressed="${mode === 'multivec'}">${e(t('tables.wb.mode_multivec'))}</button>
      </div>
    </div>
    <div class="panel-body">
      <form id="workbench-query-form" class="workbench-form">
        <div class="workbench-grid">
          <label><span>${e(t('tables.wb.table'))}</span><select id="wb-table"${tables.length ? '' : ' disabled'}>${tableOpts || `<option value="">${e(t('tables.none'))}</option>`}</select></label>
          <label><span>${e(t('tables.wb.top_k'))}</span><input id="wb-top-k" type="number" min="1" max="1024" value="${e(state.workbenchTopK || 10)}"></label>
          <label class="workbench-check"><input id="wb-explain" type="checkbox"${state.workbenchExplain === false ? '' : ' checked'}><span>${e(t('tables.wb.explain'))}</span></label>
          <div class="workbench-submit-wrap"><button type="submit" class="button primary"${!tables.length || state.workbenchBusy ? ' disabled' : ''}>${e(state.workbenchBusy ? t('tables.wb.running') : t('tables.wb.run'))}</button></div>
        </div>
        ${modeFields}
        ${payloadRow}
      </form>
      <div id="workbench-results">${resultsHtml}</div>
    </div>
  </article>`;
}

export function tableDetailCard(tbl, tm = null) {
  const ttlText = tbl.ttl_attr
    ? `${tbl.ttl_attr} (${tbl.ttl_enabled ? t('tables.ttl_on') : t('tables.ttl_off')})`
    : t('tables.ttl_none');
  const m = tbl.metrics || {};
  const metaList = keyValueList([
    [t('tables.kv.table_id'), `#${e(number(tbl.table_id))}`, { mono: true }],
    [t('tables.kv.primary_key'), e(formatKeySchema(tbl.partition_key, tbl.sort_key)), { mono: true }],
    [t('tables.kv.throughput'), e(formatThroughput(tbl.read_capacity_units, tbl.write_capacity_units)), { mono: true }],
    [t('tables.kv.ttl'), e(ttlText), { mono: Boolean(tbl.ttl_attr) }],
    [
      t('tables.kv.items_bytes'),
      `${e(formatOptNumber(m.item_count))} · ${e(formatOptBytes(m.total_bytes))}`,
      { mono: true },
    ],
    [
      t('tables.kv.rw_ops'),
      `${e(formatOptNumber(m.read_ops_total))} / ${e(formatOptNumber(m.write_ops_total))}`,
      { mono: true },
    ],
    [t('tables.kv.gsi_lag'), e(formatOptNumber(m.cdc_events_pending)), { mono: true }],
    [t('tables.kv.created'), e(formatTimestampUtc(tbl.created_at_ms)), { mono: true }],
  ]);

  const badges = [
    tbl.vector_indexes?.length ? badge('vector') : '',
    tbl.sparse_indexes?.length ? badge('BM25') : '',
    tbl.payload_indexes?.length ? badge('payload') : '',
    tbl.multi_vector_indexes?.length ? badge('MaxSim') : '',
  ]
    .filter(Boolean)
    .join(' ');

  return `<article class="panel" data-table="${e(tbl.name)}">
    <div class="panel-heading">
      <div><h3>${e(tbl.name)}</h3><small class="mono">#${e(number(tbl.table_id))} · ${e(number(tbl.partition_count))} ${e(t('tables.summary.partitions'))} · epoch ${e(number(tbl.directory_epoch))}</small></div>
      <div class="workbench-badges">${badges || badge('table')}</div>
    </div>
    <div class="panel-body">
      ${metaList}
      ${partitionsSection(tbl)}
      ${secondaryIndexesSection(tbl)}
      ${vectorIndexesSection(tbl, tm)}
      ${sparseIndexesSection(tbl)}
      ${payloadIndexesSection(tbl)}
      ${multiVectorIndexesSection(tbl)}
    </div>
  </article>`;
}

export function tablesPanel(c, state = {}) {
  const tables = Array.isArray(c?.tables) ? c.tables : [];
  const tm = c?.table_telemetry || null;
  const query = String(state.tableQuery || '')
    .trim()
    .toLowerCase();
  const feature = String(state.tableFilter || '');
  const filtered = tables.filter((tbl) => {
    if (feature === 'vector' && !(tbl.vector_indexes?.length > 0)) return false;
    if (feature === 'sparse' && !(tbl.sparse_indexes?.length > 0)) return false;
    if (feature === 'payload' && !(tbl.payload_indexes?.length > 0)) return false;
    if (feature === 'multivec' && !(tbl.multi_vector_indexes?.length > 0)) return false;
    if (feature === 'gsi' && !(tbl.gsi_count > 0)) return false;
    if (feature === 'ttl' && !tbl.ttl_enabled) return false;
    if (!query) return true;
    const hay = `${tbl.name} ${tbl.table_id} ${tbl.partition_key?.name || ''} ${tbl.sort_key?.name || ''} ${(tbl.vector_indexes || []).map((v) => v.name).join(' ')} ${(tbl.sparse_indexes || []).map((s) => `${s.name} ${s.attribute}`).join(' ')} ${(tbl.payload_indexes || []).map((p) => `${p.name} ${p.attribute} ${p.field_type}`).join(' ')} ${(tbl.multi_vector_indexes || []).map((m) => `${m.name} ${m.attribute}`).join(' ')}`.toLowerCase();
    return hay.includes(query);
  });

  const p = pageWindow(filtered.length, state.tablePage || 1, 6);
  const pagedTables = filtered.slice(p.start, p.end);
  const selectedName = pagedTables.some((tbl) => tbl.name === state.selectedTable)
    ? state.selectedTable
    : pagedTables[0]?.name || '';

  const rowsHtml = pagedTables.length
    ? pagedTables
        .map((tbl) => {
          const rowBadges = [
            tbl.vector_indexes?.length ? badge('vec') : '',
            tbl.sparse_indexes?.length ? badge('bm25') : '',
            tbl.payload_indexes?.length ? badge('payload') : '',
            tbl.multi_vector_indexes?.length ? badge('maxsim') : '',
          ]
            .filter(Boolean)
            .join(' ');
          return masterRow({
            attr: 'data-select-table',
            value: tbl.name,
            title: tbl.name,
            sub: `${formatKeySchema(tbl.partition_key, tbl.sort_key)} · ${number(tbl.partition_count)}p`,
            metaHtml: `<span class="mono">${e(formatOptNumber(tbl.metrics?.item_count))}</span>${rowBadges ? ` ${rowBadges}` : ''}`,
            selected: tbl.name === selectedName,
          });
        })
        .join('')
    : `<div class="empty-state">${e(tables.length ? t('tables.no_matching') : t('tables.none'))}</div>`;

  const detailHtml =
    pagedTables
      .map((tbl) =>
        detailPaneItem({
          attr: 'data-detail-table',
          value: tbl.name,
          selected: tbl.name === selectedName,
          bodyHtml: tableDetailCard(tbl, tm),
        }),
      )
      .join('') ||
    `<section class="panel"><div class="empty-state">${e(t('detail.select_item'))}</div></section>`;

  const toolbarHtml = masterToolbar({
    searchId: 'table-search',
    searchValue: state.tableQuery || '',
    searchPlaceholder: t('tables.search_placeholder'),
    searchLabel: t('tables.search_label'),
    filterId: 'table-feature-filter',
    filterLabel: t('tables.filter_label'),
    filterValue: feature,
    filterOptions: [
      ['', t('filter.all')],
      ['vector', t('tables.filter.vector')],
      ['sparse', t('tables.filter.sparse')],
      ['payload', t('tables.filter.payload')],
      ['multivec', t('tables.filter.multivec')],
      ['gsi', t('tables.filter.gsi')],
      ['ttl', t('tables.filter.ttl')],
    ],
  });

  return `<section id="tables-vector-panel" class="cluster-agents">
    <div class="section-toolbar"><div><h2>${e(t('tables.title'))} (${filtered.length})</h2></div></div>
    ${tableSummaryStrip(tables, tm)}
    ${masterDetail({
      toolbarHtml,
      rowsHtml,
      detailHtml,
      footerHtml: pagination('Tables', p),
    })}
    ${vectorWorkbenchPanel(tables, selectedName, state)}
  </section>`;
}
