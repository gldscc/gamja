import { pagination, pagedSurface } from '../controls/pagination.mjs';
import { escapeHtml as e } from '../format.mjs';

export function masterToolbar({
  searchId = '',
  searchValue = '',
  searchPlaceholder = '',
  searchLabel = '',
  filterId = '',
  filterLabel = '',
  filterValue = '',
  filterOptions = [],
} = {}) {
  const searchHtml = searchId
    ? `<input id="${e(searchId)}" type="search" aria-label="${e(searchLabel || searchPlaceholder || 'Search')}" placeholder="${e(searchPlaceholder)}" value="${e(searchValue)}" autocomplete="off">`
    : '';
  const filterHtml =
    filterId && filterOptions.length
      ? `<select id="${e(filterId)}" class="filter-select" aria-label="${e(filterLabel || 'Filter')}">${filterOptions
          .map((opt) => {
            const [val, label] = Array.isArray(opt) ? opt : [opt.value, opt.label];
            const selected = String(val) === String(filterValue) ? ' selected' : '';
            return `<option value="${e(val)}"${selected}>${e(label)}</option>`;
          })
          .join('')}</select>`
      : '';
  return `<div class="master-toolbar">${searchHtml}${filterHtml}</div>`;
}

export function masterRow({
  attr,
  value,
  title,
  sub = '',
  metaHtml = '',
  selected = false,
  extraAttrs = '',
}) {
  const isSelected = Boolean(selected);
  return `<button type="button" class="master-row${isSelected ? ' is-selected' : ''}" ${attr}="${e(value)}" aria-pressed="${isSelected}"${extraAttrs ? ` ${extraAttrs}` : ''}><span class="master-row-main"><span class="master-row-title">${e(title)}</span>${sub ? `<span class="master-row-sub">${e(sub)}</span>` : ''}</span>${metaHtml ? `<span class="master-row-meta">${metaHtml}</span>` : ''}</button>`;
}

export function detailPaneItem({ attr, value, selected = false, bodyHtml }) {
  return `<div class="detail-item" ${attr}="${e(value)}"${selected ? '' : ' hidden'}>${bodyHtml}</div>`;
}

export function masterDetail({
  id = '',
  titleHtml = '',
  toolbarHtml = '',
  rowsHtml = '',
  detailHtml = '',
  footerHtml = '',
  listSize = 'master',
  className = '',
} = {}) {
  const listSurface = pagedSurface({
    bodyHtml: rowsHtml,
    footerHtml,
    size: listSize,
    bodyClass: 'master-list',
  });
  return `<div${id ? ` id="${e(id)}"` : ''} class="master-detail${className ? ` ${e(className)}` : ''}"><section class="panel master-pane">${titleHtml ? `<div class="panel-heading">${titleHtml}</div>` : ''}${toolbarHtml}${listSurface}</section><div class="detail-pane">${detailHtml}</div></div>`;
}

export function pagedTable({
  headHtml = '',
  bodyHtml = '',
  emptyHtml = '',
  scope = '',
  pageInfo = null,
  size = 'md',
  wrapClass = '',
  className = '',
} = {}) {
  const tableHtml = bodyHtml
    ? `<div class="table-wrap${wrapClass ? ` ${e(wrapClass)}` : ''}"><table><thead>${headHtml}</thead><tbody>${bodyHtml}</tbody></table></div>`
    : `<div class="table-wrap${wrapClass ? ` ${e(wrapClass)}` : ''}"><table><thead>${headHtml}</thead><tbody></tbody></table></div>${emptyHtml ? `<div class="empty-state">${emptyHtml}</div>` : ''}`;
  const footerHtml = scope && pageInfo ? pagination(scope, pageInfo) : '';
  return pagedSurface({ bodyHtml: tableHtml, footerHtml, size, className });
}

export function actionPicker({
  selectId = '',
  selectAttr = '',
  selectAriaLabel = '',
  optgroups = [],
  runAttr = '',
  runLabel = 'Run',
  runPrimary = false,
  runDisabled = false,
  runTip = '',
  hintId = '',
  hintAttr = '',
  hintText = '',
} = {}) {
  const groupsHtml = optgroups
    .map((group) => {
      const options = Array.isArray(group.options) ? group.options : [];
      if (!options.length) return '';
      const optsHtml = options
        .map(
          (opt) =>
            `<option value="${e(opt.value)}"${opt.attrs ? ` ${opt.attrs}` : ''}${opt.disabled ? ' disabled' : ''}${opt.selected ? ' selected' : ''}${opt.tip ? ` data-tooltip="${e(opt.tip)}"` : ''}>${e(opt.label)}</option>`,
        )
        .join('');
      if (!group.label) return optsHtml;
      return `<optgroup${group.caution ? ' class="action-group-caution"' : ''} label="${e(group.label)}">${optsHtml}</optgroup>`;
    })
    .join('');

  const selectHtml = `<select${selectId ? ` id="${e(selectId)}"` : ''} class="action-select"${selectAttr ? ` ${selectAttr}` : ''}${selectAriaLabel ? ` aria-label="${e(selectAriaLabel)}"` : ''}>${groupsHtml}</select>`;
  const runHtml = `<button class="button ${runPrimary ? 'primary' : 'secondary'} action-run" type="button"${runAttr ? ` ${runAttr}` : ''}${runTip ? ` data-tooltip="${e(runTip)}"` : ''}${runDisabled ? ' disabled' : ''}>${e(runLabel)}</button>`;
  const hintHtml =
    hintId || hintAttr || hintText
      ? `<p${hintId ? ` id="${e(hintId)}"` : ''} class="action-hint muted"${hintAttr ? ` ${hintAttr}` : ''}>${e(hintText)}</p>`
      : '';

  return `<div class="action-picker-wrap"><div class="action-picker">${selectHtml}${runHtml}</div>${hintHtml}</div>`;
}

export function foldPanel({
  summaryLeft,
  summaryRight = '',
  bodyHtml = '',
  open = false,
  className = 'cluster-fold',
  bodyClass = '',
} = {}) {
  return `<details class="panel ${e(className)}"${open ? ' open' : ''}><summary><span>${summaryLeft}</span>${summaryRight ? `<span>${summaryRight}</span>` : ''}</summary><div class="cluster-fold-body${bodyClass ? ` ${e(bodyClass)}` : ''}">${bodyHtml}</div></details>`;
}

export function keyValueList(rows = [], className = '') {
  const items = rows
    .filter(Boolean)
    .map(([label, valueHtml, opts = {}]) => {
      const labelCls = opts?.monoLabel ? ' class="mono"' : '';
      const valCls = opts?.mono ? ' class="mono"' : '';
      const title = opts?.title ? ` title="${e(opts.title)}"` : '';
      return `<div><span${labelCls}>${e(label)}</span><strong${valCls}${title}>${valueHtml}</strong></div>`;
    })
    .join('');
  return `<div class="key-values${className ? ` ${e(className)}` : ''}">${items}</div>`;
}

export function summaryBar(tiles = [], className = 'cluster-summary-bar') {
  const items = tiles
    .filter(Boolean)
    .map(
      (tile) =>
        `<section class="panel summary-tile"><span>${e(tile.label)}</span><strong>${tile.valueHtml}</strong>${tile.subHtml ? `<small>${tile.subHtml}</small>` : ''}</section>`,
    )
    .join('');
  return `<div class="${e(className)}">${items}</div>`;
}
