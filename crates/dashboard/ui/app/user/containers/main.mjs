import * as api from '../../api.mjs';
import { escapeHtml as e, icon } from '../../format.mjs';
const $ = (id) => document.getElementById(id);
export const lifecycleButton = (record) =>
  record?.can_delete
    ? `<button type="button" class="icon-button file-action" data-container-delete="${e(encodeURIComponent(record.name))}" title="Delete empty ${record.kind}" aria-label="Delete ${e(record.name)}">${icon('trash')}</button>`
    : '';
export function createContainers({ context, onComplete }) {
  let epoch = 0;
  let selected = null,
    controller = null;
  const stop = () => {
    epoch++;
    $('container-submit').disabled = false;
    controller?.abort();
    controller = null;
    $('container-dialog').close();
    $('container-form').reset();
    selected = null;
  };
  const error = (text) => {
    $('container-error').textContent = text;
    $('container-error').hidden = false;
  };
  function open(record = null) {
    const c = context();
    if (!c) return;
    epoch++;
    selected = record;
    $('container-name').required = !record;
    $('container-name').disabled = !!record;
    $('container-form').reset();
    $('container-error').hidden = true;
    $('container-title').textContent =
      `${record ? 'Delete' : 'New'} ${c.kind === 'bucket' ? 'bucket' : 'file share'}`;
    $('container-create').hidden = !!record;
    $('container-posix').hidden = !!record || c.kind !== 'share';
    $('container-delete').hidden = !record;
    $('container-delete-name').textContent = record?.name || '';
    $('container-submit').textContent = record ? 'Delete' : 'Create';
    $('container-dialog').showModal();
    $(record ? 'container-confirm' : 'container-name').focus();
  }
  $('user-new-container').addEventListener('click', () => {
    if (context()?.can_create) open();
  });
  $('user-content').addEventListener('click', (event) => {
    const b = event.target.closest('[data-container-delete]');
    if (!b) return;
    const name = decodeURIComponent(b.dataset.containerDelete);
    const record = context()?.records.find((r) => r.name === name && r.can_delete);
    if (record) open(record);
  });
  $('container-cancel').addEventListener('click', stop);
  $('container-dialog').addEventListener('cancel', (event) => {
    event.preventDefault();
    stop();
  });
  $('container-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    if (controller) return;
    const c = context();
    if (!c) return stop();
    if (selected && !$('container-confirm').checked) return error('Confirm deletion to continue.');
    const request = selected
      ? { operation: 'delete', kind: c.kind, name: selected.name, revision: selected.revision }
      : { operation: 'create', kind: c.kind, name: $('container-name').value.trim() };
    if (!selected && c.kind === 'share') {
      Object.assign(request, {
        read_only: $('container-read-only').checked,
        uid: Number($('container-uid').value),
        gid: Number($('container-gid').value),
        mode: parseInt($('container-mode').value, 8),
      });
    }
    const current = ++epoch;
    controller = new AbortController();
    $('container-submit').disabled = true;
    try {
      await api.containerCommand(request, c.csrf, { signal: controller.signal });
      if (current !== epoch) return;
      stop();
      await onComplete();
    } catch (err) {
      if (current !== epoch) return;
      if (err.name !== 'AbortError')
        error(
          err.status === 409
            ? 'The name exists, the resource changed, or it contains data, open files or unfinished uploads.'
            : err.status === 403
              ? 'Access denied for this name.'
              : err.status === 400
                ? 'Check the name and filesystem settings.'
                : 'Request failed. Refresh before retrying.',
        );
    } finally {
      if (current === epoch) {
        controller = null;
        $('container-submit').disabled = false;
      }
    }
  });
  return { stop };
}
