import { t } from '../i18n.mjs';

// Native <select> remains the form contract; one active popover and WeakMap ownership bound lifetime.
const controls = new WeakMap();
const VARIANTS = [
  ['action-select', 'is-action'],
  ['lang-select', 'is-compact'],
  ['rail-select', 'is-rail'],
];
let active = null;
let listening = false;
let uid = 0;

function pruneActive() {
  if (active && !active.root.isConnected) active.close();
}

function ensureGlobalListeners() {
  if (listening || typeof document === 'undefined') return;
  document.addEventListener('pointerdown', (event) => {
    pruneActive();
    if (active && !active.root.contains(event.target)) active.close();
  });
  if (typeof window !== 'undefined') {
    window.addEventListener('resize', () => {
      pruneActive();
      active?.place();
    });
    window.addEventListener(
      'scroll',
      (event) => {
        pruneActive();
        if (active && !active.popup.contains(event.target)) active.close();
      },
      true,
    );
  }
  listening = true;
}

export function enhanceSelects(root = document) {
  if (!root?.querySelectorAll) return;
  ensureGlobalListeners();
  pruneActive();
  for (const select of root.querySelectorAll('select')) {
    const existing = controls.get(select);
    if (existing) {
      if (select.previousElementSibling !== existing.root) select.before(existing.root);
      existing.sync();
    } else {
      if (
        select.classList.contains('choice-native') &&
        select.previousElementSibling?.classList.contains('choice')
      ) {
        select.previousElementSibling.remove();
      }
      create(select);
    }
  }
}

export function syncSelect(select) {
  controls.get(select)?.sync();
}

function create(select) {
  const root = document.createElement('div');
  root.className = 'choice';
  for (const [sourceClass, targetClass] of VARIANTS) {
    if (select.classList.contains(sourceClass)) root.classList.add(targetClass);
  }
  const isRail = root.classList.contains('is-rail');
  const isCompact = root.classList.contains('is-compact');

  const label =
    select.getAttribute('aria-label') ||
    [...(select.labels || [])].map((l) => l.textContent).join(' ') ||
    'Select';

  const trigger = document.createElement('button');
  trigger.type = 'button';
  trigger.className = 'choice-trigger';
  trigger.setAttribute('role', 'combobox');
  trigger.setAttribute('aria-haspopup', 'listbox');
  trigger.setAttribute('aria-label', label);

  const value = document.createElement('span');
  value.className = 'choice-value';
  const arrow = document.createElement('span');
  arrow.className = 'choice-arrow';
  arrow.setAttribute('aria-hidden', 'true');
  trigger.append(value, arrow);

  const popup = document.createElement('div');
  popup.className = isRail ? 'choice-popup is-rail' : 'choice-popup';
  popup.hidden = true;

  const search = document.createElement('input');
  search.type = 'search';
  search.className = 'choice-search';
  search.placeholder = t('choice.filter');
  search.setAttribute('aria-label', `Filter ${label}`);
  search.setAttribute('role', 'combobox');
  search.setAttribute('aria-autocomplete', 'list');
  search.autocomplete = 'off';

  const list = document.createElement('div');
  list.className = 'choice-options';
  list.id = `${select.id || `choice-${++uid}`}-options`;
  list.setAttribute('role', 'listbox');
  list.setAttribute('aria-label', label);

  for (const el of [trigger, search]) {
    el.setAttribute('aria-controls', list.id);
    el.setAttribute('aria-expanded', 'false');
  }

  popup.append(search, list);
  root.append(trigger, popup);
  select.before(root);
  select.classList.add('choice-native');
  select.setAttribute('aria-hidden', 'true');
  select.tabIndex = -1;

  let visible = [];
  let optionEls = [];
  let index = 0;
  const controller = { root, popup, close, sync, place };
  controls.set(select, controller);

  function setExpanded(expanded) {
    const val = String(expanded);
    trigger.setAttribute('aria-expanded', val);
    search.setAttribute('aria-expanded', val);
  }

  function setActiveDescendant(id) {
    for (const el of [trigger, search]) {
      if (id) el.setAttribute('aria-activedescendant', id);
      else el.removeAttribute('aria-activedescendant');
    }
  }

  function place() {
    if (popup.hidden || typeof window === 'undefined') return;
    const rect = trigger.getBoundingClientRect();
    const pad = 12;
    const gap = 6;
    const maxW = Math.max(120, Math.min(isRail ? 280 : 440, window.innerWidth - pad * 2));
    const minW = Math.min(maxW, Math.max(rect.width, isRail ? rect.width : isCompact ? 156 : 220));
    popup.style.minWidth = `${Math.round(minW)}px`;
    popup.style.maxWidth = `${Math.round(maxW)}px`;
    const popH = popup.offsetHeight || 220;
    const spaceBelow = window.innerHeight - rect.bottom - pad;
    const spaceAbove = rect.top - pad;
    const openAbove = isRail
      ? spaceAbove >= Math.min(popH, 160) || spaceAbove > spaceBelow
      : spaceBelow < popH && spaceAbove > spaceBelow;
    const rawTop = openAbove ? rect.top - popH - gap : rect.bottom + gap;
    const top = Math.max(pad, Math.min(rawTop, window.innerHeight - popH - pad));
    const popW = popup.offsetWidth || minW;
    const left = Math.max(pad, Math.min(rect.left, window.innerWidth - popW - pad));
    popup.dataset.placement = openAbove ? 'top' : 'bottom';
    popup.style.top = `${Math.round(top)}px`;
    popup.style.left = `${Math.round(left)}px`;
  }

  function sync() {
    if (!root.isConnected) {
      if (active === controller) close();
      return;
    }
    root.hidden = select.hidden;
    const chosen = select.selectedOptions?.[0];
    value.textContent = chosen?.textContent || t('choice.none');
    trigger.disabled = select.disabled || ![...select.options].some((o) => !o.disabled);
    if (trigger.disabled) close();
    if (active === controller) render();
  }

  function highlight() {
    for (const [i, option] of optionEls.entries()) {
      option.classList.toggle('focused', i === index);
    }
    const id = visible.length ? `${list.id}-${index}` : '';
    setActiveDescendant(id);
    if (id) optionEls[index]?.scrollIntoView?.({ block: 'nearest' });
  }

  function render() {
    search.placeholder = t('choice.filter');
    const needle = search.value.toLocaleLowerCase('en');
    visible = [...select.options].filter(
      (o) => !o.disabled && o.textContent.toLocaleLowerCase('en').includes(needle),
    );
    index = Math.max(0, Math.min(index, visible.length - 1));
    list.replaceChildren();
    optionEls = [];
    if (!visible.length) {
      const empty = document.createElement('div');
      empty.className = 'choice-empty';
      empty.textContent = t('choice.empty');
      list.append(empty);
      setActiveDescendant('');
      place();
      return;
    }
    let lastGroup = null;
    for (const [i, o] of visible.entries()) {
      const grp = o.parentElement?.tagName === 'OPTGROUP' ? o.parentElement : null;
      if (grp && grp !== lastGroup) {
        lastGroup = grp;
        const header = document.createElement('div');
        header.className = 'choice-group-label';
        if (
          grp.classList.contains('action-group-caution') ||
          grp.classList.contains('operations-group-caution')
        ) {
          header.classList.add('is-caution');
        }
        header.textContent = grp.label;
        list.append(header);
      }
      const option = document.createElement('div');
      option.className = 'choice-option';
      option.id = `${list.id}-${i}`;
      option.setAttribute('role', 'option');
      option.setAttribute('aria-selected', String(o.selected));
      option.classList.toggle('focused', i === index);
      if (o.dataset?.tooltip) option.dataset.tooltip = o.dataset.tooltip;

      const body = document.createElement('span');
      body.className = 'choice-option-body';
      const text = document.createElement('span');
      text.className = 'choice-option-label';
      text.textContent = o.textContent;
      body.append(text);
      if (o.dataset?.tooltip) {
        const desc = document.createElement('small');
        desc.className = 'choice-option-desc';
        desc.textContent = o.dataset.tooltip;
        body.append(desc);
      }
      const check = document.createElement('span');
      check.className = 'choice-check';
      check.setAttribute('aria-hidden', 'true');
      check.textContent = o.selected ? '✓' : '';
      option.append(body, check);
      option.addEventListener('pointermove', () => {
        if (index !== i) {
          index = i;
          highlight();
        }
      });
      option.addEventListener('click', () => pick(o));
      optionEls.push(option);
      list.append(option);
    }
    highlight();
    place();
  }

  function open() {
    if (trigger.disabled) return;
    if (active && active !== controller) active.close();
    active = controller;
    popup.hidden = false;
    setExpanded(true);
    search.value = '';
    search.hidden = select.options.length <= 6;
    const enabled = [...select.options].filter((o) => !o.disabled);
    index = Math.max(0, enabled.findIndex((o) => o.selected));
    render();
    place();
    if (!search.hidden) search.focus();
  }

  function close(restoreFocus = false) {
    popup.hidden = true;
    setExpanded(false);
    setActiveDescendant('');
    if (active === controller) active = null;
    if (restoreFocus && trigger.isConnected) trigger.focus();
  }

  function pick(option) {
    select.value = option.value;
    sync();
    close(true);
    select.dispatchEvent(new Event('change', { bubbles: true }));
  }

  function onKeyDown(event) {
    const isOpen = active === controller;
    if (event.key === 'Escape') {
      if (isOpen) {
        event.preventDefault();
        close(true);
      }
      return;
    }
    if (event.key === 'Tab') {
      if (isOpen) {
        close();
        if (event.target === search) trigger.focus();
      }
      return;
    }
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp' || event.key === 'Home' || event.key === 'End') {
      event.preventDefault();
      if (!isOpen) {
        open();
        return;
      }
      if (!visible.length) return;
      index =
        event.key === 'Home'
          ? 0
          : event.key === 'End'
            ? visible.length - 1
            : (index + (event.key === 'ArrowDown' ? 1 : -1) + visible.length) % visible.length;
      highlight();
      return;
    }
    if (event.key === 'Enter' || (event.key === ' ' && event.target === trigger)) {
      event.preventDefault();
      if (!isOpen) open();
      else if (visible[index]) pick(visible[index]);
    }
  }

  trigger.addEventListener('click', () => (active === controller ? close() : open()));
  trigger.addEventListener('keydown', onKeyDown);
  search.addEventListener('keydown', onKeyDown);
  search.addEventListener('input', () => {
    index = 0;
    render();
  });
  for (const labelEl of select.labels || []) {
    labelEl.addEventListener('click', (event) => {
      event.preventDefault();
      trigger.focus();
    });
  }
  if (typeof MutationObserver !== 'undefined') {
    new MutationObserver(sync).observe(select, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ['disabled', 'selected', 'label', 'hidden'],
    });
  }
  sync();
}
