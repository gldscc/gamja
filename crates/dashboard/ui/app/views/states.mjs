import { escapeHtml as e } from '../format.mjs';
import { t } from '../i18n.mjs';

const mark = '/console/assets/brand/mark.svg';

export function routeName(hash) {
  return hash.replace(/^#\/?/, '').split('?')[0] || 'overview';
}

export function stateView(
  kind,
  { session = false, full = false, loadingText = null } = {},
) {
  const missing = kind === 'not-found';
  const denied = kind === 'denied';
  const loading = kind === 'connecting';
  const title = denied
    ? t('state.access_denied')
    : missing
      ? t('state.not_found')
      : loading
        ? t('state.connecting')
        : t('state.offline');
  const detail = denied
    ? t('state.denied_detail')
    : missing
      ? ''
      : loading
        ? session
          ? t('state.checking_session')
          : loadingText || t('state.waiting_telemetry')
        : t('state.server_unreachable');
  const heading = full ? 'h1' : 'h2';
  const visual = missing
    ? `<div class="state-code" aria-hidden="true"><span>4</span><img src="${mark}" alt="" /><span>4</span></div>`
    : `<div class="state-orbit" aria-hidden="true"><span class="orbit-track"></span><span class="orbit-track inner"></span><img src="${mark}" alt="" />${loading ? '' : '<span class="orbit-interrupted">!</span>'}</div>`;
  const actions = loading
    ? '<div class="state-progress" aria-hidden="true"><span></span></div>'
    : `<div class="state-actions">${
        denied
          ? `<a class="button primary" href="#/buckets">${e(t('state.back_buckets'))} <span aria-hidden="true">↗</span></a>`
          : missing
            ? `<a class="button primary" href="/console/#/overview">${e(t('state.back_overview'))} <span aria-hidden="true">↗</span></a>`
            : `<button class="button primary" data-retry="${session ? 'session' : 'telemetry'}">${e(t('state.try_again'))} <span aria-hidden="true">↻</span></button>`
      }</div>`;
  return `<section class="system-state ${loading ? 'is-connecting' : ''} ${full ? 'state-full' : ''}" ${loading ? 'role="status" aria-live="polite"' : ''}>
    <div class="state-art">${visual}<span class="state-cross first" aria-hidden="true"></span><span class="state-cross last" aria-hidden="true"></span></div>
    <div class="state-copy"><${heading}>${e(title)}</${heading}>${detail ? `<p>${e(detail)}</p>` : ''}</div>
    ${actions}
  </section>`;
}
