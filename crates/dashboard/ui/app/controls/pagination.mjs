import { escapeHtml as e } from '../format.mjs';

export function pageWindow(total, requested = 1, size = 20) {
  const pages = Math.max(1, Math.ceil(total / size));
  const page = Math.min(pages, Math.max(1, Number.isSafeInteger(requested) ? requested : 1));
  const start = (page - 1) * size;
  return { page, pages, start, end: Math.min(start + size, total), total };
}

export function pageTokens(current = 1, totalPages = 1) {
  const total = Math.max(1, Number(totalPages) || 1);
  if (total <= 1) return [1];
  const cur = Math.min(total, Math.max(1, Number(current) || 1));
  const anchors = new Set([1, total]);
  for (const n of [cur - 1, cur, cur + 1]) {
    if (n >= 1 && n <= total) anchors.add(n);
  }
  if (cur <= 2) {
    anchors.add(2);
    if (total >= 5) anchors.add(total - 1);
  }
  if (cur >= total - 1) {
    anchors.add(total - 1);
    if (total >= 5) anchors.add(2);
  }
  const sorted = [...anchors].sort((a, b) => a - b);
  const tokens = [sorted[0]];
  for (let i = 1; i < sorted.length; i++) {
    const prev = sorted[i - 1];
    const next = sorted[i];
    if (next - prev === 2) tokens.push(prev + 1, next);
    else if (next - prev > 2) tokens.push('…', next);
    else tokens.push(next);
  }
  return tokens;
}

export function pagination(scope, p, { alwaysShow = true } = {}) {
  if (!alwaysShow && p.pages <= 1) return '';
  const tokens = pageTokens(p.page, p.pages);
  const prevBtn = `<button type="button" class="page-btn page-nav" data-page-scope="${e(scope)}" data-page-action="previous" data-page="${Math.max(1, p.page - 1)}" aria-label="Previous page"${p.page <= 1 ? ' disabled' : ''}>‹</button>`;
  const nextBtn = `<button type="button" class="page-btn page-nav" data-page-scope="${e(scope)}" data-page-action="next" data-page="${Math.min(p.pages, p.page + 1)}" aria-label="Next page"${p.page >= p.pages ? ' disabled' : ''}>›</button>`;
  const pageBtns = tokens
    .map((tok) =>
      tok === '…'
        ? '<span class="page-ellipsis" aria-hidden="true">…</span>'
        : `<button type="button" class="page-btn${tok === p.page ? ' is-current' : ''}" data-page-scope="${e(scope)}" data-page-action="page-${tok}" data-page="${tok}"${tok === p.page ? ' aria-current="page"' : ''}>${tok}</button>`,
    )
    .join('');
  const rangeLabel = p.total ? `${p.start + 1}–${p.end} / ${p.total}` : '0';
  return `<nav class="pagination" data-pagination="${e(scope)}" tabindex="-1" aria-label="${e(scope)} pagination"><span class="pagination-range">${rangeLabel}</span><div class="pagination-pages">${prevBtn}${pageBtns}${nextBtn}</div><span class="sr-only pagination-position" aria-live="polite">Page ${p.page} of ${p.pages}</span></nav>`;
}

export function pagedSurface({
  bodyHtml = '',
  footerHtml = '',
  size = 'md',
  className = '',
  bodyClass = '',
} = {}) {
  return `<div class="paged-surface is-${e(size)}${className ? ` ${e(className)}` : ''}"><div class="paged-surface-body${bodyClass ? ` ${e(bodyClass)}` : ''}">${bodyHtml}</div>${footerHtml}</div>`;
}

export function restorePageFocus(root, scope, action) {
  const target =
    [...root.querySelectorAll('[data-page-scope]')].find(
      (button) =>
        button.dataset.pageScope === scope &&
        button.dataset.pageAction === action &&
        !button.disabled,
    ) || root.querySelector(`[data-pagination="${scope}"]`) || root.querySelector('[data-pagination]');
  target?.focus({ preventScroll: true });
}
