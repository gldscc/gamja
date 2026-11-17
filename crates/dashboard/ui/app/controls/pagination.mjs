import { escapeHtml as e } from '../format.mjs';
export function pageWindow(total, requested = 1, size = 20) {
  const pages = Math.max(1, Math.ceil(total / size));
  const page = Math.min(pages, Math.max(1, Number.isSafeInteger(requested) ? requested : 1));
  const start = (page - 1) * size;
  return { page, pages, start, end: Math.min(start + size, total), total };
}
export function pagination(scope, p) {
  if (p.pages <= 1) return '';
  const button = (label, page, disabled) =>
    `<button class="button secondary" data-page-scope="${e(scope)}" data-page-action="${label.toLowerCase()}" data-page="${page}" ${disabled ? 'disabled' : ''}>${label}</button>`;
  return `<nav class="pagination" data-pagination="${e(scope)}" tabindex="-1" aria-label="${e(scope)} pagination"><span class="pagination-range">${p.start + 1}–${p.end} of ${p.total}</span><div>${button('First', 1, p.page === 1)}${button('Previous', p.page - 1, p.page === 1)}<span class="pagination-position" aria-live="polite">Page ${p.page} of ${p.pages}</span>${button('Next', p.page + 1, p.page === p.pages)}</div></nav>`;
}
export function restorePageFocus(root, scope, action) {
  const target =
    [...root.querySelectorAll('[data-page-scope]')].find(
      (button) =>
        button.dataset.pageScope === scope &&
        button.dataset.pageAction === action &&
        !button.disabled,
    ) || root.querySelector('[data-pagination]');
  target?.focus({ preventScroll: true });
}
