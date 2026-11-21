import { escapeHtml as e, icon } from '../format.mjs';

export function matchingCommands(commands, query) {
  const terms = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
  return commands
    .filter(({ label, group }) => {
      const text = `${label} ${group}`.toLowerCase();
      return terms.every((term) => text.includes(term));
    })
    .slice(0, 12);
}

export function installQuickOpen({ commands, available, toast }) {
  const dialog = document.getElementById('quick-open');
  const search = document.getElementById('quick-query');
  const results = document.getElementById('quick-results');
  const status = document.getElementById('quick-status');
  let matches = [];
  let selected = 0;

  function select(index) {
    if (matches.length === 0) return;
    selected = (index + matches.length) % matches.length;
    const items = results.querySelectorAll('button');
    items.forEach((item, i) => item.classList.toggle('selected', i === selected));
    items[selected].scrollIntoView({ block: 'nearest' });
    status.textContent = matches[selected].label;
  }

  function render() {
    matches = matchingCommands(commands(), search.value);
    selected = 0;
    results.innerHTML = matches
      .map(({ label, group }, i) => `<button type="button" data-quick-result="${i}"${i === 0 ? ' class="selected"' : ''}><span>${e(label)}</span><small>${e(group)}</small>${icon('chevron')}</button>`)
      .join('');
    status.textContent = matches.length ? matches[0].label : 'No matching destinations or actions.';
  }

  function open() {
    if (!available() || document.querySelector('dialog[open]')) return;
    search.value = '';
    render();
    dialog.showModal();
    search.focus();
  }

  function run(index) {
    const command = matches[index];
    if (!command || !available()) return;
    dialog.close();
    if (command.href) location.hash = command.href;
    else Promise.resolve().then(command.run).catch(() => toast('Action could not be completed.'));
  }

  document.querySelectorAll('[data-open-quick]').forEach((button) =>
    button.addEventListener('click', open),
  );
  search.addEventListener('input', render);
  dialog.addEventListener('close', () => {
    if (dialog.open) return;
    matches = [];
    search.value = '';
    status.textContent = '';
    results.replaceChildren();
  });
  dialog.addEventListener('click', (event) => {
    const button = event.target.closest('[data-quick-result]');
    if (button) run(Number(button.dataset.quickResult));
  });
  search.addEventListener('keydown', (event) => {
    if (event.isComposing) return;
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      event.preventDefault();
      select(selected + (event.key === 'ArrowDown' ? 1 : -1));
    } else if (event.key === 'Enter') {
      event.preventDefault();
      run(selected);
    }
  });
  document.addEventListener('keydown', (event) => {
    if ((event.metaKey || event.ctrlKey) && !event.altKey && event.key.toLowerCase() === 'k') {
      if (!available() || event.defaultPrevented) return;
      if (!dialog.open && document.querySelector('dialog[open]')) return;
      event.preventDefault();
      if (dialog.open) search.focus();
      else open();
    }
  });

  return () => {
    if (dialog.open) dialog.close();
  };
}
