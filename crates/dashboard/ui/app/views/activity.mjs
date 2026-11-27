import { number, byteText, duration, icon, badge, escapeHtml as e } from '../format.mjs';
import { pageWindow, pagination } from '../controls/pagination.mjs';
import { t } from '../i18n.mjs';
import { autopilotPanel, observabilityHooksPanel } from './ops.mjs';
import {
  detailPaneItem,
  keyValueList,
  masterDetail,
  masterRow,
  masterToolbar,
  summaryBar,
} from './primitives.mjs';

export function activity(s, state = {}) {
  const {
    operationPage = 1,
    operationQuery = '',
    operationState = '',
    selectedJob = null,
    auditLog = null,
    auditQuery = '',
    auditOutcome = '',
    auditPage = 1,
    selectedAudit = null,
  } = state;
  const query = String(operationQuery).trim().toLowerCase();
  const jobs = (s.jobs || []).filter(
    (job) =>
      (!operationState || job.state === operationState) &&
      `${job.id} ${job.name} ${job.detail}`.toLowerCase().includes(query),
  );
  const p = pageWindow(jobs.length, operationPage, 5);
  const pagedJobs = jobs.slice(p.start, p.end);
  const activeJobId = pagedJobs.some((j) => String(j.id) === String(selectedJob))
    ? String(selectedJob)
    : pagedJobs[0]
      ? String(pagedJobs[0].id)
      : '';

  const jobToolbar = masterToolbar({
    searchId: 'operation-search',
    searchValue: operationQuery,
    searchPlaceholder: t('activity.search_ops'),
    searchLabel: t('activity.search_ops'),
    filterId: 'operation-state',
    filterLabel: t('activity.op_status'),
    filterValue: operationState,
    filterOptions: [
      ['', t('activity.all_statuses')],
      ['running', t('activity.status.running')],
      ['submitted', t('activity.status.submitted')],
      ['complete', t('activity.status.complete')],
      ['failed', t('activity.status.failed')],
    ],
  });

  const jobRows = pagedJobs.length
    ? pagedJobs
        .map((j) => {
          const jid = String(j.id ?? '—');
          return masterRow({
            attr: 'data-select-job',
            value: jid,
            title: `#${jid} · ${j.name}`,
            sub: j.detail,
            metaHtml: badge(j.state),
            selected: jid === activeJobId,
          });
        })
        .join('')
    : `<div class="empty-state">${icon('activity')}<strong>${e((s.jobs || []).length ? t('activity.no_matching_ops') : t('activity.no_ops'))}</strong></div>`;

  const jobDetails = pagedJobs.length
    ? pagedJobs
        .map((j) => {
          const jid = String(j.id ?? '—');
          return detailPaneItem({
            attr: 'data-detail-job',
            value: jid,
            selected: jid === activeJobId,
            bodyHtml: `<section class="panel"><div class="panel-heading"><h2>#${e(jid)} · ${e(j.name)}</h2>${badge(j.state)}</div><div class="panel-body"><p>${e(j.detail)}</p>${j.progress !== null ? `<progress class="progress" max="1" value="${j.progress}" aria-label="${e(j.name)}"></progress>` : ''}</div></section>`,
          });
        })
        .join('')
    : `<section class="panel"><div class="empty-state">${e(t('detail.select_item'))}</div></section>`;

  const r = s.runtime;
  const m = s.memory;
  const runtimePanel = `<section class="panel"><div class="panel-heading"><div><h2>${e(t('activity.runtime'))}</h2></div></div>${keyValueList([
    [t('activity.rt.uptime'), duration(r.uptime_seconds)],
    [t('activity.rt.accounted'), byteText(m.accounted_bytes)],
    [t('activity.rt.page_cache'), byteText(m.cache_bytes)],
    [t('activity.rt.budget'), byteText(m.budget_bytes)],
    [t('activity.rt.rss'), byteText(m.rss_bytes, true)],
    [
      t('activity.rt.io_rate'),
      `${byteText(s.performance.read_bytes_per_second)}/s · ${byteText(s.performance.write_bytes_per_second)}/s`,
    ],
    [t('activity.rt.errors'), `${number(s.performance.errors_per_second)}/s`],
    [
      t('activity.rt.io_mode'),
      e(s.volume.buffered_io ? t('activity.rt.io_buffered') : t('activity.rt.io_native')),
    ],
    [
      t('activity.rt.allocation'),
      e(s.volume.append_only ? t('activity.rt.append_only') : t('activity.rt.recycling')),
    ],
  ])}</section>`;

  let auditSection = '';
  if (auditLog) {
    const entries = Array.isArray(auditLog.entries) ? [...auditLog.entries].reverse() : [];
    const aQuery = String(auditQuery).trim().toLowerCase();
    const filteredAudit = entries.filter((entry) => {
      if (auditOutcome && String(entry.outcome) !== auditOutcome) return false;
      return (
        !aQuery ||
        `${entry.seq} ${entry.actor} ${entry.action} ${entry.target} ${entry.detail}`
          .toLowerCase()
          .includes(aQuery)
      );
    });
    const auditP = pageWindow(filteredAudit.length, auditPage, 6);
    const pagedAudit = filteredAudit.slice(auditP.start, auditP.end);
    const activeAuditSeq = pagedAudit.some((entry) => String(entry.seq) === String(selectedAudit))
      ? String(selectedAudit)
      : pagedAudit[0]
        ? String(pagedAudit[0].seq)
        : '';
    const auditToolbar = masterToolbar({
      searchId: 'audit-search',
      searchValue: auditQuery,
      searchPlaceholder: t('filter.search'),
      searchLabel: t('activity.search_audit'),
      filterId: 'audit-outcome-filter',
      filterLabel: t('activity.audit_outcome'),
      filterValue: auditOutcome,
      filterOptions: [
        ['', t('filter.all')],
        ['ok', t('activity.outcome.ok')],
        ['error', t('activity.outcome.error')],
      ],
    });
    const auditRows = pagedAudit.length
      ? pagedAudit
          .map((entry) => {
            const seq = String(entry.seq);
            return masterRow({
              attr: 'data-select-audit',
              value: seq,
              title: `#${seq} · ${entry.action}`,
              sub: `${entry.target} · ${entry.actor}`,
              metaHtml: badge(entry.outcome),
              selected: seq === activeAuditSeq,
            });
          })
          .join('')
      : `<div class="empty-state">${e(t('activity.no_audit'))}</div>`;
    const auditDetails = pagedAudit.length
      ? pagedAudit
          .map((entry) => {
            const seq = String(entry.seq);
            return detailPaneItem({
              attr: 'data-detail-audit',
              value: seq,
              selected: seq === activeAuditSeq,
              bodyHtml: `<section class="panel"><div class="panel-heading"><h2>#${e(seq)} · ${e(entry.action)}</h2>${badge(entry.outcome)}</div>${keyValueList([
                [
                  t('cluster.th.timestamp'),
                  e(entry.timestamp_ms ? new Date(entry.timestamp_ms).toISOString() : '—'),
                  { mono: true },
                ],
                [t('cluster.th.actor'), `${e(entry.actor)} (${e(entry.actor_role)})`],
                [t('cluster.th.target'), e(entry.target), { mono: true }],
                [t('cluster.th.detail'), e(entry.detail)],
                [t('cluster.th.hash'), e(entry.entry_hash || '—'), { mono: true }],
              ])}</section>`,
            });
          })
          .join('')
      : `<section class="panel"><div class="empty-state">${e(t('detail.select_item'))}</div></section>`;
    auditSection = `<section class="activity-audit"><div class="section-toolbar"><h2>${e(t('activity.audit'))} <span class="mono muted">Head #${e(auditLog.head_seq ?? 0)}</span></h2></div>${masterDetail({
      toolbarHtml: auditToolbar,
      rowsHtml: auditRows,
      detailHtml: auditDetails,
      footerHtml: pagination('Audit', auditP),
    })}</section>`;
  }

  const summaryHtml = summaryBar(
    [
      { label: t('activity.writers'), valueHtml: number(r.transactions) },
      { label: t('activity.read_views'), valueHtml: number(r.read_views) },
      { label: t('activity.waiters'), valueHtml: number(r.write_waiters) },
    ],
    'activity-summary',
  );

  const jobsMasterDetail = masterDetail({
    titleHtml: `<h2>${e(t('activity.jobs'))} <span class="listing-count">(${jobs.length})</span></h2>`,
    toolbarHtml: jobToolbar,
    rowsHtml: jobRows,
    detailHtml: `${jobDetails}${runtimePanel}`,
    footerHtml: pagination('Operations', p),
  });

  return `${summaryHtml}${jobsMasterDetail}${auditSection}${observabilityHooksPanel(state)}${autopilotPanel(state)}`;
}
