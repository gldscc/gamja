import { sha256 } from '../../vendor/noble-hashes/sha2.js';
export { sha256 };
export const base64 = (bytes) => btoa(String.fromCharCode(...bytes));
export const hex = (bytes) => [...bytes].map((n) => n.toString(16).padStart(2, '0')).join('');
export async function hashRange(file, start, end, { signal, full, onRead } = {}) {
  const hash = sha256.create();
  try {
    for (let offset = start; offset < end; offset += 1024 * 1024) {
      signal?.throwIfAborted();
      const bytes = new Uint8Array(
        await file.slice(offset, Math.min(end, offset + 1024 * 1024)).arrayBuffer(),
      );
      signal?.throwIfAborted();
      hash.update(bytes);
      full?.update(bytes);
      onRead?.(offset + bytes.length);
      await new Promise((resolve) => setTimeout(resolve, 0));
    }
    return hash.digest();
  } finally {
    hash.destroy();
  }
}
export async function source(file, signal) {
  const hash = sha256.create();
  hash.update(new TextEncoder().encode(JSON.stringify([file.name, file.size, file.lastModified])));
  await hashRange(file, 0, Math.min(file.size, 1024 * 1024), { signal, full: hash });
  if (file.size > 1024 * 1024)
    await hashRange(file, Math.max(1024 * 1024, file.size - 1024 * 1024), file.size, {
      signal,
      full: hash,
    });
  return {
    name: file.name,
    size: file.size,
    modified: file.lastModified,
    fingerprint: hex(hash.digest()),
    content_type: file.type || 'application/octet-stream',
  };
}
