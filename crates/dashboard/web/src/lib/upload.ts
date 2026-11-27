import { sha256 } from '@noble/hashes/sha2.js';
import { sendUploadPart, uploadCommand, type UploadContext } from './api';
import type { UploadSession, UploadSource, UploadStatusResponse } from './types';

export const HASH_CHUNK_BYTES = 1024 * 1024;

export class SourceMismatchError extends Error {
  constructor(message = 'Select the original file.') {
    super(message);
    this.name = 'SourceMismatchError';
  }
}

export function base64(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

export function hex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export interface HashRangeOptions {
  signal?: AbortSignal;
  full?: ReturnType<typeof sha256.create>;
  onRead?: (offset: number) => void;
}

export async function hashRange(
  file: Blob,
  start: number,
  end: number,
  { signal, full, onRead }: HashRangeOptions = {},
): Promise<Uint8Array> {
  const hash = sha256.create();
  try {
    for (let offset = start; offset < end; offset += HASH_CHUNK_BYTES) {
      signal?.throwIfAborted();
      const slice = file.slice(offset, Math.min(end, offset + HASH_CHUNK_BYTES));
      const chunk = new Uint8Array(await slice.arrayBuffer());
      signal?.throwIfAborted();
      hash.update(chunk);
      full?.update(chunk);
      onRead?.(offset + chunk.length);
      await new Promise<void>((resolve) => setTimeout(resolve, 0));
    }
    return hash.digest();
  } finally {
    hash.destroy();
  }
}

export async function computeSourceFingerprint(
  file: File,
  signal?: AbortSignal,
): Promise<UploadSource> {
  const hash = sha256.create();
  try {
    hash.update(new TextEncoder().encode(JSON.stringify([file.name, file.size, file.lastModified])));
    await hashRange(file, 0, Math.min(file.size, HASH_CHUNK_BYTES), { signal, full: hash });
    if (file.size > HASH_CHUNK_BYTES) {
      await hashRange(file, Math.max(HASH_CHUNK_BYTES, file.size - HASH_CHUNK_BYTES), file.size, {
        signal,
        full: hash,
      });
    }
    return {
      name: file.name,
      size: file.size,
      modified: file.lastModified,
      fingerprint: hex(hash.digest()),
      content_type: file.type || 'application/octet-stream',
    };
  } finally {
    hash.destroy();
  }
}

export interface TransferOptions {
  session?: UploadSession;
  expectedVersion?: string | null;
  signal?: AbortSignal;
  onProgress?: (ratio: number, statusText: string) => void;
}

export async function resumableUpload(
  ctx: UploadContext,
  file: File,
  { session: initialSession, expectedVersion, signal, onProgress }: TransferOptions = {},
): Promise<UploadSession> {
  const selected = await computeSourceFingerprint(file, signal);
  let session = initialSession;
  if (
    session &&
    (['name', 'size', 'modified', 'fingerprint'] as const).some(
      (k) => session!.source[k] !== selected[k],
    )
  ) {
    throw new SourceMismatchError('Select the original file.');
  }
  if (!session) {
    const started = await uploadCommand<{ session: UploadSession }>(
      ctx,
      'begin',
      { source: selected, expected_version: expectedVersion || null },
      { signal },
    );
    session = started.session;
  }

  const parts = new Map<number, { number: number; size: number; sha256: string }>();
  let after: number | null = 0;
  do {
    const page: UploadStatusResponse = await uploadCommand<UploadStatusResponse>(
      ctx,
      'status',
      { id: session.id, after_part: after },
      { signal },
    );
    if (page.session.status === 'done') {
      onProgress?.(1, 'Upload complete');
      return session;
    }
    for (const part of page.parts) {
      parts.set(part.number, part);
    }
    after = page.next_part;
  } while (after !== null);

  let confirmed = [...parts.values()].reduce((acc, p) => acc + p.size, 0);
  const full = sha256.create();
  try {
    for (let n = 1, start = 0; start < file.size; n++, start += session.part_bytes) {
      const end = Math.min(file.size, start + session.part_bytes);
      const known = parts.get(n);
      onProgress?.(
        file.size > 0 ? confirmed / file.size : 0,
        known ? 'Verifying saved parts' : 'Hashing part',
      );
      const checksum = base64(await hashRange(file, start, end, { signal, full }));
      if (known) {
        if (known.size !== end - start || known.sha256 !== checksum) {
          throw new SourceMismatchError(
            'Saved parts differ from the selected file. Discard this upload before starting again.',
          );
        }
      } else {
        onProgress?.(file.size > 0 ? confirmed / file.size : 0, `Uploading part ${n}`);
        await sendUploadPart(ctx, session.id, n, file.slice(start, end), checksum, {
          signal,
          onProgress: (loaded) =>
            onProgress?.(
              file.size > 0 ? (confirmed + loaded) / file.size : 0,
              `Uploading part ${n}`,
            ),
        });
        confirmed += end - start;
        onProgress?.(file.size > 0 ? confirmed / file.size : 1, 'Part saved');
      }
    }

    onProgress?.(1, 'Verifying and publishing');
    await uploadCommand(
      ctx,
      'complete',
      { id: session.id, sha256: base64(full.digest()) },
      { signal },
    );
    for (;;) {
      signal?.throwIfAborted();
      const state = await uploadCommand(ctx, 'status', { id: session.id }, { signal });
      if (state.session.status === 'done') break;
      if (state.session.status === 'failed') {
        throw new Error('Publication failed. Refresh and review this upload.');
      }
      await new Promise<void>((resolve) => setTimeout(resolve, 1000));
    }
    onProgress?.(1, 'Upload complete');
    return session;
  } finally {
    full.destroy();
  }
}
