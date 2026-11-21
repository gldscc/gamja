import { transfer, SourceMismatch } from '../uploads/transfer.mjs';
import { command as uploadCommand } from '../uploads/api.mjs';
import * as api from '../../api.mjs';
import { byteText, escapeHtml as e, icon } from '../../format.mjs';
const $ = (id) => document.getElementById(id);
export function itemActions(item, path) {
  if (!item.version) return '';
  const data = e(
    encodeURIComponent(JSON.stringify({ path, version: item.version, kind: item.kind || 'file' })),
  );
  const button = (op, label, glyph) =>
    `<button type="button" class="icon-button file-action" data-item-op="${op}" data-item="${data}" aria-label="${label} ${e(item.name || path)}" title="${label}">${icon(glyph)}</button>`;
  return `<div class="file-row-actions">${item.can_replace ? button('replace', 'Replace contents', 'refresh') : ''}${item.can_copy ? button('copy', 'Copy', 'copy') : ''}${item.can_move ? button('move', 'Move or rename', 'move') : ''}${item.can_delete ? button('delete', item.kind === 'directory' ? 'Delete empty folder' : item.kind === 'prefix-marker' ? 'Delete folder marker' : 'Delete', 'trash') : ''}</div>`;
}
function join(c, name) {
  return c.kind === 'objects' ? `${c.path}${name}` : c.path ? `${c.path}/${name}` : name;
}
export function createFileActions({ context, onComplete }) {
  let epoch = 0,
    active = null,
    operation = 'mkdir',
    item = null;
  let replacement = null;
  let resuming = null;
  function stop(clear = false) {
    if ($('dav-credential-dialog').open) $('dav-credential-dialog').close();
    $('dav-credential-password').value = '';
    epoch++;
    replacement = null;
    resuming = null;
    active?.abort();
    active = null;
    if ($('file-dialog').open) $('file-dialog').close();
    $('file-input').value = '';
    if (clear) {
      item = null;
      $('file-status').textContent = '';
      $('file-name').value = '';
      $('file-target-share').value = '';
      $('file-error').textContent = '';
    }
  }
  function prepare(title) {
    $('file-dialog-title').textContent = title;
    $('file-error').hidden = true;
    $('file-progress').hidden = true;
    $('file-name-label').hidden = false;
    $('file-name').hidden = false;
    $('file-name').disabled = false;
    $('file-name').maxLength = operation === 'mkdir' ? 255 : 4096;
    $('file-submit').hidden = false;
    $('file-submit').disabled = false;
    $('file-status').textContent = '';
    $('file-destination').hidden = true;
    $('file-confirm-row').hidden = true;
    $('file-delete-confirm').checked = false;
    $('file-confirm-copy').textContent = 'Permanently delete this item.';
    $('file-name-label').textContent = 'Name';
  }
  function errorMessage(error) {
    return error.name === 'AbortError'
      ? 'Request canceled. Refresh to check the result.'
      : error.status === 400
        ? 'Invalid path or filename.'
        : error.status === 409
          ? 'The item changed, the destination exists, or the folder is not empty.'
          : error.status === 401 || error.status === 403
            ? 'Access denied.'
            : 'Operation failed. Refresh before retrying.';
  }
  $('user-new-folder').addEventListener('click', () => {
    if (!context()?.can_mkdir) return;
    operation = 'mkdir';
    item = null;
    prepare('New folder');
    $('file-submit').textContent = 'Create folder';
    $('file-name').value = '';
    $('file-dialog').showModal();
    $('file-name').focus();
  });
  $('user-content').addEventListener('click', (event) => {
    const resume = event.target.closest('[data-upload-resume]');
    const discard = event.target.closest('[data-upload-discard]');
    if (resume || discard) {
      const c = context();
      const session = c?.uploads?.sessions.find(
        (s) => s.id === (resume?.dataset.uploadResume || discard?.dataset.uploadDiscard),
      );
      if (!session) return;
      if (resume) {
        resuming = { ...session, share: c.share, kind: c.kind };
        replacement = null;
        $('file-input').multiple = false;
        $('file-input').click();
        return;
      }
      operation = 'abort-upload';
      item = session;
      prepare('Discard upload');
      $('file-confirm-copy').textContent = 'Discard saved upload parts.';
      $('file-name-label').hidden = true;
      $('file-name').hidden = true;
      $('file-name').disabled = true;
      $('file-status').textContent = session.path;
      $('file-confirm-row').hidden = false;
      $('file-submit').textContent = 'Discard saved parts';
      $('file-dialog').showModal();
      return;
    }
    const button = event.target.closest('[data-item-op]');
    if (!button || !context()) return;
    try {
      item = JSON.parse(decodeURIComponent(button.dataset.item));
    } catch {
      return;
    }
    operation = button.dataset.itemOp;
    if (operation === 'replace') {
      const c = context();
      replacement = { ...item, share: c.share, kind: c.kind };
      resuming = null;
      $('file-input').multiple = false;
      $('file-input').click();
      return;
    }
    if (!['copy', 'move', 'delete'].includes(operation)) return;
    prepare({ copy: 'Copy', move: 'Move or rename', delete: 'Delete' }[operation]);
    const c = context();
    $('file-status').textContent = item.path;
    $('file-submit').textContent = { copy: 'Copy', move: 'Move', delete: 'Delete' }[operation];
    if (operation === 'delete') {
      $('file-name-label').hidden = true;
      $('file-name').hidden = true;
      $('file-name').disabled = true;
      $('file-confirm-row').hidden = false;
    } else {
      $('file-name-label').textContent = 'Destination path';
      $('file-name').value = operation === 'copy' ? `${item.path}.copy` : item.path;
      $('file-destination').hidden = c.kind !== 'objects';
      $('file-target-share').value = c.share;
    }
    $('file-dialog').showModal();
    if (operation !== 'delete') $('file-name').focus();
  });
  $('file-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    const c = context();
    if (!c) return;
    const current = epoch;
    const name = $('file-name').value;
    if (
      operation === 'mkdir' &&
      (!c.can_mkdir || !name || name.includes('/') || name === '.' || name === '..')
    ) {
      $('file-error').textContent = 'Enter a single folder name.';
      $('file-error').hidden = false;
      return;
    }
    if (['delete', 'abort-upload'].includes(operation) && !$('file-delete-confirm').checked) {
      $('file-error').textContent = 'Confirm deletion.';
      $('file-error').hidden = false;
      return;
    }
    if (
      ['copy', 'move'].includes(operation) &&
      (!name ||
        (name === item.path &&
          (!c.kind || c.kind === 'files' || $('file-target-share').value === c.share)))
    ) {
      $('file-error').textContent = 'Choose a different destination.';
      $('file-error').hidden = false;
      return;
    }
    $('file-submit').disabled = true;
    active = new AbortController();
    try {
      let result;
      if (operation === 'abort-upload')
        result = await uploadCommand(
          { ...c, path: item.path },
          'abort',
          { id: item.id },
          { signal: active.signal },
        );
      else if (operation === 'mkdir')
        result = await api.mkdir(c.share, join(c, name), c.csrf, c.kind);
      else
        result = await api.storageCommand(
          {
            operation,
            share: c.share,
            path: item.path,
            version: item.version,
            ...(operation === 'delete'
              ? {}
              : {
                  target: name,
                  target_share: c.kind === 'objects' ? $('file-target-share').value : c.share,
                }),
          },
          c.csrf,
          c.kind,
          { signal: active.signal },
        );
      if (current !== epoch) return;
      if (result?.source_removed === false) {
        $('file-status').textContent =
          'Destination created. The source was retained; refresh both locations.';
        $('file-submit').hidden = true;
      } else $('file-dialog').close();
      await onComplete();
    } catch (error) {
      if (current !== epoch) return;
      $('file-error').textContent = errorMessage(error);
      $('file-error').hidden = false;
    } finally {
      if (current === epoch) {
        active = null;
        $('file-submit').disabled = false;
      }
    }
  });
  $('user-upload').addEventListener('click', () => {
    replacement = null;
    resuming = null;
    if (context()?.can_upload) {
      $('file-input').multiple = true;
      $('file-input').click();
    }
  });
  $('file-input').addEventListener('cancel', () => {
    replacement = null;
    resuming = null;
  });
  $('file-input').addEventListener('change', async () => {
    const files = Array.from($('file-input').files),
      c = context();
    $('file-input').value = '';
    const expected = replacement;
    const session = resuming;
    resuming = null;
    replacement = null;
    if (
      !files.length ||
      !c ||
      ((expected || session) && files.length !== 1) ||
      (expected
        ? expected.share !== c.share || expected.kind !== c.kind
        : session
          ? session.share !== c.share || session.kind !== c.kind
          : !c.can_upload)
    )
      return;
    const batch = files.length > 1;
    prepare(session ? 'Resume upload' : expected ? 'Replace contents' : batch ? 'Upload files' : 'Upload');
    $('file-name-label').hidden = true;
    $('file-name').hidden = true;
    $('file-name').disabled = true;
    $('file-submit').hidden = true;
    $('file-progress').hidden = false;
    $('file-progress').value = 0;
    $('file-status').textContent = batch ? `${files.length} files selected` : files[0].name;
    $('file-dialog').showModal();
    const oversized = files.find((file) => file.size > c.max_upload_bytes);
    if (oversized) {
      $('file-error').textContent = `${oversized.name} exceeds the ${byteText(c.max_upload_bytes)} file limit.`;
      $('file-error').hidden = false;
      return;
    }
    const current = ++epoch;
    active = new AbortController();
    const { signal } = active;
    let completed = 0;
    try {
      for (const file of files) {
        if (current !== epoch) return;
        const path = session?.path || expected?.path || join(c, file.name);
        const label = `${batch ? `${completed + 1} of ${files.length} · ` : ''}${path}`;
        $('file-status').textContent = `${label} · ${byteText(file.size)}`;
        const onProgress = (ratio, phase) => {
          if (current !== epoch) return;
          $('file-progress').value = (completed + ratio) / files.length;
          if (phase) $('file-status').textContent = `${label} · ${phase}`;
        };
        if (c.resumable && (file.size > 8 * 1024 * 1024 || session)) {
          $('file-close').setAttribute(
            'data-tooltip',
            'Pause transfers and keep saved parts. Accepted publication continues on the server.',
          );
          await transfer({ ...c, path }, file, {
            session,
            expectedVersion: expected?.version,
            signal,
            onProgress,
          });
        } else {
          await api.uploadFile(c.share, path, file, c.csrf, {
            kind: c.kind,
            expectedVersion: expected?.version,
            signal,
            onProgress,
          });
        }
        completed++;
        if (current === epoch) $('file-progress').value = completed / files.length;
      }
      if (current !== epoch) return;
      $('file-status').textContent = batch
        ? `${completed} files uploaded`
        : `${expected?.path || files[0].name} · Upload complete`;
      await onComplete();
    } catch (error) {
      if (current !== epoch) return;
      $('file-error').textContent =
        error instanceof SourceMismatch ? error.message : errorMessage(error);
      if (batch && completed < files.length)
        $('file-error').textContent = `${completed} of ${files.length} uploads confirmed. ${files[completed].name}: ${$('file-error').textContent}`;
      $('file-error').hidden = false;
      if (completed > 0 && completed < files.length) await onComplete();
    } finally {
      if (current === epoch) {
        active = null;
        $('file-close').setAttribute(
          'data-tooltip',
          'Close this operation. Saved parts remain available.',
        );
      }
    }
  });
  $('file-close').addEventListener('click', () => {
    stop();
    onComplete();
  });
  $('file-dialog').addEventListener('cancel', () => {
    stop();
    onComplete();
  });
  $('dav-credential-close').addEventListener('click', () => $('dav-credential-dialog').close());
  $('dav-credential-dialog').addEventListener('close', () => {
    $('dav-credential-password').value = '';
    $('dav-credential-expires').textContent = '';
  });
  $('dav-credential-copy').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText($('dav-credential-password').value);
      $('dav-credential-copy').textContent = 'Copied';
    } catch {
      $('dav-credential-copy').textContent = 'Copy failed';
    }
  });
  document.addEventListener('click', async (event) => {
    const issue = event.target.closest('[data-dav-credentials]');
    if (issue) {
      const c = context();
      if (!c) return;
      const current = epoch;
      issue.disabled = true;
      try {
        const value = await api.request('/auth/dav/credentials', {
          method: 'POST',
          headers: { 'X-CSRF-Token': c.csrf },
        });
        if (epoch !== current) return;
        $('dav-credential-password').value = value.password;
        $('dav-credential-user').value = value.username;
        $('dav-credential-expires').textContent =
          'Expires ' + new Date(value.expires_at * 1000).toISOString();
        $('dav-credential-copy').textContent = 'Copy password';
        $('dav-credential-dialog').showModal();
      } catch {
        if (epoch === current) issue.textContent = 'Credential request failed';
      } finally {
        issue.disabled = false;
      }
      return;
    }

    const dav = event.target.closest('[data-copy-dav]');
    if (!dav && !event.target.closest('[data-copy-mount]')) return;
    try {
      await navigator.clipboard.writeText(
        $(dav ? 'user-dav-url' : 'user-mount-command').textContent,
      );
      event.target.textContent = 'Copied';
    } catch {
      event.target.textContent = 'Select and copy the command';
    }
  });
  return { stop };
}
