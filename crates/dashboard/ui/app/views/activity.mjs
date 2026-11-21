import { pageWindow, pagination } from '../controls/pagination.mjs';
import { number, byteText, duration, icon, badge, escapeHtml as e } from '../format.mjs';
export function activity(s, { operationPage = 1, operationQuery = '', operationState = '' } = {}) {
  const query = operationQuery.trim().toLowerCase();
  const jobs = s.jobs.filter((job) =>
    (!operationState || job.state === operationState) &&
    `${job.id} ${job.name} ${job.detail}`.toLowerCase().includes(query),
  );
  const p = pageWindow(jobs.length, operationPage, 5);
  const filters = `<div class="operation-filters"><input type="search" id="operation-search" aria-label="Search operations" placeholder="Search operations" maxlength="128" value="${e(operationQuery)}"><select id="operation-state" aria-label="Operation status">${[
    ['', 'All statuses'], ['running', 'Running'], ['submitted', 'Submitted'],
    ['complete', 'Complete'], ['failed', 'Failed'],
  ].map(([value, label]) => `<option value="${value}"${value === operationState ? ' selected' : ''}>${label}</option>`).join('')}</select></div>`;
  const r = s.runtime,
    m = s.memory;
  return `<div class="activity-summary">${[
    ['Active writers', r.transactions],
    ['Read views', r.read_views],
    ['Writer waiters', r.write_waiters],
  ]
    .map(
      ([title, value]) =>
        `<section class="panel summary-tile"><span>${title}</span><strong>${number(value)}</strong></section>`,
    )
    .join(
      '',
    )}</div><div class="activity-layout"><section class="panel"><div class="panel-heading"><div><h2>Operations <span class="listing-count">(${jobs.length})</span></h2></div></div>${filters}${
    jobs.length
      ? `<div class="task-list">${jobs
          .slice(p.start, p.end)
          .map(
            (j) =>
              `<div class="task"><div class="task-heading"><strong>#${e(j.id || '—')} · ${e(j.name)}</strong>${badge(j.state)}</div><p>${e(j.detail)}</p>${j.progress !== null ? `<progress class="progress" max="1" value="${j.progress}" aria-label="${e(j.name)} progress"></progress>` : ''}</div>`,
          )
          .join('')}</div>${pagination('Operations', p)}`
      : `<div class="empty-state">${icon('activity')}<strong>${s.jobs.length ? 'No matching operations' : 'No operations in this process'}</strong></div>`
  }</section><section class="panel"><div class="panel-heading"><div><h2>Runtime</h2></div></div><div class="key-values"><div><span>Console uptime</span><strong>${duration(r.uptime_seconds)}</strong></div><div><span>Accounted memory</span><strong>${byteText(m.accounted_bytes)}</strong></div><div><span>Page cache</span><strong>${byteText(m.cache_bytes)}</strong></div><div><span>Accounting budget</span><strong>${byteText(m.budget_bytes)}</strong></div><div><span>Process RSS</span><strong>${byteText(m.rss_bytes, true)}</strong></div><div><span>Store read rate</span><strong>${byteText(s.performance.read_bytes_per_second)}/s</strong></div><div><span>Store write rate</span><strong>${byteText(s.performance.write_bytes_per_second)}/s</strong></div><div><span>Read / commit errors</span><strong>${number(s.performance.errors_per_second)}/s</strong></div><div><span>I/O mode</span><strong>${s.volume.buffered_io ? 'Buffered positional' : 'Native'}</strong></div><div><span>Allocation</span><strong>${s.volume.append_only ? 'Append-only' : 'Recycling'}</strong></div></div></section></div>`;
}
