import { strict as assert } from 'node:assert';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { CovilCa } from '../src/covil-ca.js';

const raw = Buffer.from('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a', 'hex');
const id = `ed25519-sha256:${createHash('sha256').update(raw).digest('hex')}`;
function dto(state: string) { const at = '2026-01-01T00:00:00.000Z'; const history = [{ revision: 1, state: 'active', at }]; if (state !== 'active') history.push({ revision: 2, state, at }); return { schemaVersion: '1', identity: { id: 'subject:test', kind: 'individual', verification: 'not-document-verified' }, key: { id, algorithm: 'Ed25519', publicKey: raw.toString('base64url'), state, revision: history.length }, binding: { subjectId: 'subject:test', proofMethod: 'ed25519-challenge', provedAt: at }, history }; }

test('resolves CA states and preserves the requested key identifier', async () => {
  for (const state of ['active', 'suspended', 'revoked']) {
    const request: typeof fetch = async url => { assert.equal(String(url), `https://ca.example/v1/keys/${id}`); return Response.json(dto(state)); };
    const result = await new CovilCa(new URL('https://ca.example'), 100, 2, request).lookup(id);
    assert.equal(result.status, 'found');
    if (result.status === 'found') assert.equal(result.state, state);
  }
});

test('handles unknown keys, inconsistent answers and bounded retries', async () => {
  let calls = 0;
  const request: typeof fetch = async () => { calls++; return calls < 3 ? new Response('', { status: 503 }) : Response.json(dto('active')); };
  assert.equal((await new CovilCa(new URL('https://ca.example'), 100, 2, request).lookup(id)).status, 'found');
  assert.equal(calls, 3);
  assert.equal((await new CovilCa(new URL('https://ca.example'), 100, 2, async () => Response.json({ schemaVersion: '1', error: { code: 'key_not_found' } }, { status: 404 })).lookup(id)).status, 'unknown');
  assert.equal((await new CovilCa(new URL('https://ca.example'), 100, 2, async () => new Response('', { status: 404 })).lookup(id)).status, 'unavailable');
  assert.equal((await new CovilCa(new URL('https://ca.example'), 100, 2, async () => Response.json({ ...dto('active'), key: {} })).lookup(id)).status, 'unavailable');
  const wrong = dto('active');
  wrong.key.publicKey = Buffer.alloc(32, 1).toString('base64url');
  assert.equal((await new CovilCa(new URL('https://ca.example'), 100, 2, async () => Response.json(wrong)).lookup(id)).status, 'unavailable');
  const prefixed: typeof fetch = async url => { assert.equal(String(url), `https://ca.example/proxy/v1/keys/${id}`); return Response.json(dto('active')); };
  assert.equal((await new CovilCa(new URL('https://ca.example/proxy'), 100, 2, prefixed).lookup(id)).status, 'found');
});

test('retries transport timeouts only up to the configured limit', async () => {
  let calls = 0;
  const request: typeof fetch = async (_url, init) => {
    calls++;
    return new Promise((_resolve, reject) => {
      const signal = init?.signal;
      const guard = setTimeout(() => reject(new Error('abort was not delivered')), 1000);
      signal?.addEventListener('abort', () => { clearTimeout(guard); reject(new Error('timeout')); }, { once: true });
    });
  };
  assert.equal((await new CovilCa(new URL('https://ca.example'), 5, 2, request).lookup(id)).status, 'unavailable');
  assert.equal(calls, 3);
});

test('definitive HTTP errors and malformed bodies are not retried', async () => {
  for (const response of [new Response('', { status: 500 }), new Response('{', { status: 200 }), new Response('x'.repeat(16385), { status: 200 })]) {
    let calls = 0;
    const result = await new CovilCa(new URL('https://ca.example'), 100, 2, async () => { calls++; return response; }).lookup(id);
    assert.equal(result.status, 'unavailable');
    assert.equal(calls, 1);
  }
});

test('slow CA response body aborts and retries within the configured budget', async () => {
  let calls = 0;
  const request: typeof fetch = async (_url, init) => {
    calls++;
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new TextEncoder().encode('{'));
        init?.signal?.addEventListener('abort', () => controller.error(new Error('timeout')), { once: true });
      },
    });
    return new Response(stream);
  };
  const guard = setTimeout(() => {}, 1000);
  try {
    assert.equal((await new CovilCa(new URL('https://ca.example'), 10, 2, request).lookup(id)).status, 'unavailable');
    assert.equal(calls, 3);
  } finally { clearTimeout(guard); }
});
