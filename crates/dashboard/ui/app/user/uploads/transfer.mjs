import { command, sendPart } from './api.mjs';
import { source, hashRange, sha256, base64 } from './hash.mjs';
export class SourceMismatch extends Error {}
export async function transfer(c, file, { session, expectedVersion, signal, onProgress } = {}) {
  const selected = await source(file, signal);
  if (
    session &&
    ['name', 'size', 'modified', 'fingerprint'].some((k) => session.source[k] !== selected[k])
  )
    throw new SourceMismatch('Select the original file.');
  if (!session)
    ({ session } = await command(
      c,
      'begin',
      { source: selected, expected_version: expectedVersion || null },
      { signal },
    ));
  const parts = new Map();
  let after = 0;
  do {
    const page = await command(c, 'status', { id: session.id, after_part: after }, { signal });
    if (page.session.status === 'done') {
      onProgress?.(1, 'Upload complete');
      return session;
    }
    for (const p of page.parts) parts.set(p.number, p);
    after = page.next_part;
  } while (after !== null);
  let confirmed = [...parts.values()].reduce((n, p) => n + p.size, 0);
  const full = sha256.create();
  try {
    for (let n = 1, start = 0; start < file.size; n++, start += session.part_bytes) {
      const end = Math.min(file.size, start + session.part_bytes),
        known = parts.get(n);
      onProgress?.(confirmed / file.size, known ? 'Verifying saved parts' : 'Hashing part');
      const checksum = base64(await hashRange(file, start, end, { signal, full }));
      if (known) {
        if (known.size !== end - start || known.sha256 !== checksum)
          throw new SourceMismatch(
            'Saved parts differ from the selected file. Discard this upload before starting again.',
          );
      } else {
        onProgress?.(confirmed / file.size, `Uploading part ${n}`);
        await sendPart(c, session.id, n, file.slice(start, end), checksum, {
          signal,
          onProgress: (loaded) =>
            onProgress?.((confirmed + loaded) / file.size, `Uploading part ${n}`),
        });
        confirmed += end - start;
        onProgress?.(confirmed / file.size, 'Part saved');
      }
    }
    onProgress?.(1, 'Verifying and publishing');
    await command(c, 'complete', { id: session.id, sha256: base64(full.digest()) }, { signal });
    for (;;) {
      signal?.throwIfAborted();
      const state = await command(c, 'status', { id: session.id }, { signal });
      if (state.session.status === 'done') break;
      if (state.session.status === 'failed')
        throw new Error('Publication failed. Refresh and review this upload.');
      await new Promise((resolve) => setTimeout(resolve, 1000));
    }
    onProgress?.(1, 'Upload complete');
    return session;
  } finally {
    full.destroy();
  }
}
