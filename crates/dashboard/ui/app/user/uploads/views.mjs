import { escapeHtml as e, byteText, icon } from '../../format.mjs';
import { t } from '../../i18n.mjs';

function expiresText(seconds) {
  if (!seconds) return '—';
  const date = new Date(seconds * 1000);
  return Number.isFinite(date.valueOf())
    ? date.toISOString().replace('T', ' ').replace('.000Z', '')
    : '—';
}

export function pendingUploads(page) {
  if (!page || (!page.sessions.length && !page.next_cursor && !page.has_previous)) return '';
  const rows = page.sessions
    .map((s) => {
      const actions =
        s.status === 'completing'
          ? `<span class="muted">${e(t('uploads.publishing', 'Publishing'))}</span>`
          : `<button class="icon-button" data-upload-resume="${e(s.id)}" title="${e(t('uploads.resume_tip', 'Reselect the source file and resume'))}" aria-label="Resume ${e(s.path)}">${icon('upload')}</button><button class="icon-button" data-upload-discard="${e(s.id)}" title="${e(t('uploads.discard_tip', 'Discard saved parts'))}" aria-label="Discard ${e(s.path)}">${icon('trash')}</button>`;
      return `<tr><td class="mono">${e(s.path)}</td><td class="mono">${byteText(s.source.size)}</td><td class="mono">${e(expiresText(s.expires_at))}</td><td><div class="file-row-actions">${actions}</div></td></tr>`;
    })
    .join('');
  const pager =
    page.next_cursor || page.has_previous
      ? `<div class="pagination"><button class="text-button" data-upload-page${page.next_cursor ? '' : ' disabled'}>${e(t('uploads.next', 'Next uploads'))}</button>${page.has_previous ? `<button class="text-button" data-upload-first>${e(t('uploads.first', 'First page'))}</button>` : ''}</div>`
      : '';
  return `<section class="panel pending-uploads"><div class="panel-heading"><h2>${e(t('uploads.unfinished', 'Unfinished uploads'))}</h2></div><div class="table-wrap"><table><thead><tr><th>${e(t('uploads.destination', 'Destination'))}</th><th>${e(t('user.size', 'Size'))}</th><th>${e(t('uploads.expires_utc', 'Expires (UTC)'))}</th><th><span class="sr-only">${e(t('user.actions', 'Actions'))}</span></th></tr></thead><tbody>${rows}</tbody></table></div>${pager}</section>`;
}
