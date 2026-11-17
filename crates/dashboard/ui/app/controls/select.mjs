// Native values remain the form contract; one active popover and weak ownership bound lifetime.
const controls = new WeakMap();
let active = null;
let listening = false;
export function enhanceSelects(root = document) {
  if (!listening) {
    document.addEventListener('pointerdown', (event) => {
      if (active && !active.root.contains(event.target)) active.close();
    });
    listening = true;
  }
  if (active && !active.root.isConnected) active.close();
  for (const select of root.querySelectorAll('select')) if (!controls.has(select)) create(select);
}
export function syncSelect(select) {
  controls.get(select)?.sync();
}
function create(select) {
  const root = document.createElement('div');
  root.className = 'choice';
  const trigger = document.createElement('button');
  trigger.type = 'button';
  trigger.className = 'choice-trigger';
  trigger.setAttribute('role', 'combobox');
  trigger.setAttribute('aria-haspopup', 'listbox');
  trigger.setAttribute('aria-expanded', 'false');
  const label =
    select.getAttribute('aria-label') ||
    [...(select.labels || [])].map((l) => l.textContent).join(' ') ||
    'Select';
  trigger.setAttribute('aria-label', label);
  const value = document.createElement('span');
  value.className = 'choice-value';
  const arrow = document.createElement('span');
  arrow.className = 'choice-arrow';
  arrow.setAttribute('aria-hidden', 'true');
  trigger.append(value, arrow);
  const popup = document.createElement('div');
  popup.className = 'choice-popup';
  popup.hidden = true;
  const search = document.createElement('input');
  search.type = 'search';
  search.className = 'choice-search';
  search.placeholder = 'Filter options';
  search.setAttribute('aria-label', `Filter ${label}`);
  search.setAttribute('role', 'combobox');
  search.setAttribute('aria-autocomplete', 'list');
  search.autocomplete = 'off';
  const list = document.createElement('div');
  list.className = 'choice-options';
  list.id = `${select.id}-options`;
  list.setAttribute('role', 'listbox');
  list.setAttribute('aria-label', label);
  trigger.setAttribute('aria-controls', list.id);
  search.setAttribute('aria-controls', list.id);
  popup.append(search, list);
  root.append(trigger, popup);
  select.before(root);
  select.hidden = true;
  select.setAttribute('aria-hidden', 'true');
  select.tabIndex = -1;
  let visible = [],
    index = 0;
  const controller = { root, close, sync };
  controls.set(select, controller);
  function sync() {
    const chosen = select.selectedOptions[0];
    value.textContent = chosen?.textContent || 'No options';
    trigger.disabled = select.disabled || ![...select.options].some((o) => !o.disabled);
    if (trigger.disabled) close();
    if (active === controller) render();
  }
  function render() {
    visible = [...select.options].filter(
      (o) =>
        !o.disabled &&
        o.textContent.toLocaleLowerCase('en').includes(search.value.toLocaleLowerCase('en')),
    );
    index = Math.max(0, Math.min(index, visible.length - 1));
    list.replaceChildren();
    if (!visible.length) {
      const empty = document.createElement('div');
      empty.className = 'choice-empty';
      empty.textContent = 'No matching options';
      list.append(empty);
      trigger.removeAttribute('aria-activedescendant');
      search.removeAttribute('aria-activedescendant');
      return;
    }
    for (const [i, o] of visible.entries()) {
      const option = document.createElement('div');
      option.className = 'choice-option';
      option.id = `${list.id}-${i}`;
      option.setAttribute('role', 'option');
      option.setAttribute('aria-selected', String(o.selected));
      option.classList.toggle('focused', i === index);
      const text = document.createElement('span');
      text.textContent = o.textContent;
      const check = document.createElement('span');
      check.className = 'choice-check';
      check.setAttribute('aria-hidden', 'true');
      check.textContent = o.selected ? '✓' : '';
      option.append(text, check);
      option.addEventListener('pointermove', () => {
        index = i;
        highlight();
      });
      option.addEventListener('click', () => pick(o));
      list.append(option);
    }
    highlight();
  }
  function highlight() {
    for (const [i, option] of [...list.children].entries())
      option.classList.toggle('focused', i === index);
    const id = visible.length ? `${list.id}-${index}` : '';
    if (id) {
      trigger.setAttribute('aria-activedescendant', id);
      search.setAttribute('aria-activedescendant', id);
      list.children[index]?.scrollIntoView({ block: 'nearest' });
    }
  }
  function open() {
    if (trigger.disabled) return;
    active?.close();
    active = controller;
    popup.hidden = false;
    trigger.setAttribute('aria-expanded', 'true');
    search.setAttribute('aria-expanded', 'true');
    search.value = '';
    search.hidden = select.options.length <= 6;
    index = Math.max(
      0,
      [...select.options].filter((o) => !o.disabled).findIndex((o) => o.selected),
    );
    render();
    if (!search.hidden) search.focus();
  }
  function close(focus = false) {
    popup.hidden = true;
    trigger.setAttribute('aria-expanded', 'false');
    search.setAttribute('aria-expanded', 'false');
    trigger.removeAttribute('aria-activedescendant');
    search.removeAttribute('aria-activedescendant');
    if (active === controller) active = null;
    if (focus) trigger.focus();
  }
  function pick(option) {
    select.value = option.value;
    sync();
    close(true);
    select.dispatchEvent(new Event('change', { bubbles: true }));
  }
  function keys(event) {
    if (event.key === 'Escape') {
      event.preventDefault();
      close(true);
      return;
    }
    if (event.key === 'Tab') {
      close();
      if (event.target === search) trigger.focus();
      return;
    }
    if (['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(event.key)) {
      event.preventDefault();
      if (active !== controller) {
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
    if ((event.key === 'Enter' || event.key === ' ') && event.target === trigger) {
      event.preventDefault();
      if (active !== controller) open();
      else if (visible[index]) pick(visible[index]);
      return;
    }
    if (event.key === 'Enter' && event.target === search) {
      event.preventDefault();
      if (visible[index]) pick(visible[index]);
    }
  }
  trigger.addEventListener('click', () => (active === controller ? close() : open()));
  trigger.addEventListener('keydown', keys);
  search.addEventListener('keydown', keys);
  search.addEventListener('input', () => {
    index = 0;
    render();
  });
  for (const label of select.labels || [])
    label.addEventListener('click', (event) => {
      event.preventDefault();
      trigger.focus();
    });
  new MutationObserver(sync).observe(select, {
    childList: true,
    subtree: true,
    attributes: true,
    attributeFilter: ['disabled', 'selected', 'label'],
  });
  sync();
}
