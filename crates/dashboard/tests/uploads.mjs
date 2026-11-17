import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { source } from '../ui/app/user/uploads/hash.mjs';
import { transfer, SourceMismatch } from '../ui/app/user/uploads/transfer.mjs';
const sum = (b) => createHash('sha256').update(b).digest('base64');
test('resume verifies saved ranges and publishes the selected full-file checksum', async () => {
  const oldFetch = globalThis.fetch,
    oldXHR = globalThis.XMLHttpRequest;
  const bytes = Buffer.alloc(9 * 1024 * 1024, 37),
    file = new File([bytes], 'large.bin', { lastModified: 10, type: 'application/octet-stream' });
  const session = { id: 'upload-id', source: await source(file), part_bytes: 8 * 1024 * 1024 };
  const c = { kind: 'objects', share: 'data', path: 'large.bin', csrf: 'csrf' };
  const sent = [];
  let completed = 0,
    finished = false;
  globalThis.fetch = async (_url, options) => {
    const q = JSON.parse(options.body);
    if (q.operation === 'status')
      return new Response(
        JSON.stringify({
          session: { ...session, status: finished ? 'done' : 'open' },
          parts: [
            {
              number: 1,
              size: session.part_bytes,
              sha256: sum(bytes.subarray(0, session.part_bytes)),
            },
          ],
          next_part: null,
        }),
      );
    if (q.operation === 'complete') {
      assert.equal(q.sha256, sum(bytes));
      completed++;
      finished = true;
      return new Response('{}');
    }
    throw Error(`Unexpected command ${q.operation}`);
  };
  globalThis.XMLHttpRequest = class {
    constructor() {
      this.upload = {};
      this.status = 200;
      this.response = {};
      this.headers = {};
    }
    open(_method, url) {
      this.url = url;
    }
    setRequestHeader(k, v) {
      this.headers[k] = v;
    }
    async send(blob) {
      const b = Buffer.from(await blob.arrayBuffer());
      assert.equal(this.headers['X-Content-SHA256'], sum(b));
      sent.push(new URL(this.url, 'https://local').searchParams.get('number'));
      this.onload();
    }
    abort() {
      this.onabort();
    }
  };
  try {
    await transfer(c, file, { session });
    assert.deepEqual(sent, ['2']);
    assert.equal(completed, 1);
    finished = false;
    const changed = Buffer.from(bytes);
    changed[4 * 1024 * 1024] = 99;
    const other = new File([changed], 'large.bin', {
      lastModified: 10,
      type: 'application/octet-stream',
    });
    assert.equal((await source(other)).fingerprint, session.source.fingerprint);
    await assert.rejects(transfer(c, other, { session }), SourceMismatch);
    assert.equal(completed, 1);
    const abort = new AbortController();
    abort.abort();
    await assert.rejects(transfer(c, file, { session, signal: abort.signal }), {
      name: 'AbortError',
    });
  } finally {
    globalThis.fetch = oldFetch;
    globalThis.XMLHttpRequest = oldXHR;
  }
});

test('last upload page retains a route back to the first page', async () => {
  const { pendingUploads } = await import('../ui/app/user/uploads/views.mjs');
  const html = pendingUploads({ sessions: [], next_cursor: null, has_previous: true });
  assert(html.includes('data-upload-first'));
  assert(html.includes('data-upload-page disabled'));
  assert.equal(pendingUploads({ sessions: [], next_cursor: null }), '');
});
