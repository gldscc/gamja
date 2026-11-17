import { request, ApiError } from '../../api.mjs';
export function command(c, operation, extra = {}, options = {}) {
  return request('/console/api/user/uploads/command', {
    ...options,
    timeoutMs: operation === 'complete' ? 600000 : 12000,
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': c.csrf },
    body: JSON.stringify({
      operation,
      kind: c.kind === 'objects' ? 'bucket' : 'share',
      share: c.share,
      path: c.path,
      ...extra,
    }),
  });
}
export function sendPart(c, id, number, file, checksum, { signal, onProgress } = {}) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    const abort = () => xhr.abort();
    xhr.open(
      'POST',
      '/console/api/user/uploads/part?' +
        new URLSearchParams({
          kind: c.kind === 'objects' ? 'bucket' : 'share',
          share: c.share,
          path: c.path,
          id,
          number,
        }),
    );
    xhr.withCredentials = true;
    xhr.timeout = 600000;
    xhr.responseType = 'json';
    xhr.setRequestHeader('X-CSRF-Token', c.csrf);
    xhr.setRequestHeader('X-Content-SHA256', checksum);
    xhr.setRequestHeader('Content-Type', 'application/octet-stream');
    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable) onProgress?.(e.loaded);
    };
    const finish = () => signal?.removeEventListener('abort', abort);
    xhr.onload = () => {
      finish();
      if (xhr.status >= 200 && xhr.status < 300) resolve(xhr.response);
      else reject(new ApiError(xhr.status));
    };
    xhr.onerror = xhr.ontimeout = () => {
      finish();
      reject(new ApiError(xhr.status || 503));
    };
    xhr.onabort = () => {
      finish();
      reject(new DOMException('Upload paused', 'AbortError'));
    };
    if (signal?.aborted) {
      reject(new DOMException('Upload paused', 'AbortError'));
      return;
    }
    signal?.addEventListener('abort', abort, { once: true });
    xhr.send(file);
  });
}
