import { escapeHtml as e } from '../format.mjs';
const mark = '/console/assets/brand/mark.svg';

export function routeName(hash) {
  return hash.replace(/^#\/?/, '').split('?')[0] || 'overview';
}

export function stateView(
  kind,
  { session = false, full = false, loadingText = 'Waiting for telemetry.' } = {},
) {
  const missing = kind === 'not-found';
  const denied = kind === 'denied';
  const loading = kind === 'connecting';
  const title = denied
    ? 'Access denied'
    : missing
      ? 'Page not found'
      : loading
        ? 'Connecting'
        : 'Connection unavailable';
  const detail = denied
    ? 'Your role does not allow this resource.'
    : missing
      ? ''
      : loading
        ? session
          ? 'Checking your session.'
          : loadingText
        : 'Server unreachable.';
  const heading = full ? 'h1' : 'h2';
  const visual = missing
    ? `<div class="state-code" aria-hidden="true"><span>4</span><img src="${mark}" alt="" /><span>4</span></div>`
    : `<div class="state-orbit" aria-hidden="true"><span class="orbit-track"></span><span class="orbit-track inner"></span><img src="${mark}" alt="" />${loading ? '' : '<span class="orbit-interrupted">!</span>'}</div>`;
  return `<section class="system-state ${loading ? 'is-connecting' : ''} ${full ? 'state-full' : ''}" ${loading ? 'role="status" aria-live="polite"' : ''}>
    <div class="state-art">${visual}<span class="state-cross first" aria-hidden="true"></span><span class="state-cross last" aria-hidden="true"></span></div>
    <div class="state-copy"><${heading}>${title}</${heading}>${detail ? `<p>${e(detail)}</p>` : ''}</div>
    ${loading ? '<div class="state-progress" aria-hidden="true"><span></span></div>' : `<div class="state-actions">${denied ? '<a class="button primary" href="#/buckets">Back to buckets <span aria-hidden="true">↗</span></a>' : missing ? '<a class="button primary" href="/console/#/overview">Back to overview <span aria-hidden="true">↗</span></a>' : `<button class="button primary" data-retry="${session ? 'session' : 'telemetry'}">Try again <span aria-hidden="true">↻</span></button>`}</div>`}
  </section>`;
}
