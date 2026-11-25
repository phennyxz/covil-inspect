import { strict as assert } from 'node:assert';
import { createHash } from 'node:crypto';
import { chmod, mkdtemp, open, readFile, readdir, rename, rm, stat, symlink, unlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { mock, test } from 'node:test';
import { readQuarantine, receive } from '../src/receive.js';

test('preserves and hashes exact bytes, including at the limit', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'inspect-'));
  try {
    const bytes = Buffer.from([0, 255, 3, 10]);
    const result = await receive([bytes.subarray(0, 2), bytes.subarray(2)], dir, bytes.length);
    assert.equal(result.status, 'received');
    if (result.status !== 'received') return;
    assert.deepEqual(await readFile(join(dir, result.quarantineId)), bytes);
    assert.deepEqual(await readQuarantine(dir, result), bytes);
    assert.equal(result.sha256, createHash('sha256').update(bytes).digest('hex'));
    assert.equal((await stat(join(dir, result.quarantineId))).mode & 0o777, 0o600);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('anchored read detects tampering and replacement', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'inspect-'));
  try {
    const receipt = await receive([Buffer.from('original')], dir);
    assert.equal(receipt.status, 'received');
    if (receipt.status !== 'received') return;
    const path = join(dir, receipt.quarantineId);
    await writeFile(path, 'tampered');
    await assert.rejects(readQuarantine(dir, receipt));
    await rm(path);
    await symlink('/dev/null', path);
    await assert.rejects(readQuarantine(dir, receipt));
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('rejects insecure and symlinked quarantine directories', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'inspect-'));
  const link = `${dir}-link`;
  try {
    await symlink(dir, link);
    assert.equal((await receive([], link)).status, 'refused');
    await chmod(dir, 0o755);
    assert.equal((await receive([], dir)).status, 'refused');
  } finally { await rm(link, { force: true }); await rm(dir, { recursive: true, force: true }); }
});

test('rejects replacement of the quarantine directory after reception', async () => {
  const parent = await mkdtemp(join(tmpdir(), 'inspect-'));
  const dir = join(parent, 'q');
  const moved = join(parent, 'moved');
  const { mkdir } = await import('node:fs/promises');
  try {
    await mkdir(dir, { mode: 0o700 });
    const receipt = await receive([Buffer.from('abc')], dir);
    assert.equal(receipt.status, 'received');
    if (receipt.status !== 'received') return;
    await rename(dir, moved); await symlink(moved, dir);
    await assert.rejects(readQuarantine(dir, receipt));
  } finally { await rm(parent, { recursive: true, force: true }); }
});

test('handles empty input and concurrent independent receptions', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'inspect-'));
  try {
    const results = await Promise.all([receive([], dir, 0), receive([Buffer.from('a')], dir), receive([Buffer.from('b')], dir)]);
    assert.ok(results.every(result => result.status === 'received'));
    const ids = results.flatMap(result => result.status === 'received' ? [result.quarantineId] : []);
    assert.equal(new Set(ids).size, 3);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('reports invalid chunks as internal errors', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'inspect-'));
  try {
    assert.deepEqual(await receive(['bad'] as unknown as Uint8Array[], dir), { status: 'refused', reason: 'internal_error' });
    assert.deepEqual(await readdir(dir), []);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('refuses oversized and interrupted reception and removes partial files', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'inspect-'));
  try {
    assert.deepEqual(await receive([Buffer.alloc(3)], dir, 2), { status: 'refused', reason: 'input_limit' });
    async function* interrupted() { yield Buffer.from('part'); throw new Error('broken stream'); }
    assert.deepEqual(await receive(interrupted(), dir), { status: 'refused', reason: 'interrupted' });
    assert.deepEqual(await readdir(dir), []);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('reports storage failure without returning a hash', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'inspect-'));
  try {
    const path = join(dir, 'file');
    await writeFile(path, 'x');
    assert.deepEqual(await receive([Buffer.from('data')], path), { status: 'refused', reason: 'storage_failure' });
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('a sync failure after complete reception preserves the full hash and reports storage failure', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'inspect-'));
  const probe = await open(join(dir, 'probe'), 'w');
  const prototype = Object.getPrototypeOf(probe) as { sync: () => Promise<void> };
  await probe.close();
  await rm(join(dir, 'probe'));
  const sync = mock.method(prototype, 'sync', async () => { throw new Error('simulated sync failure'); });
  try {
    const data = Buffer.from('complete');
    const result = await receive([data], dir);
    assert.equal(result.status, 'storage_failed');
    if (result.status === 'storage_failed') assert.equal(result.sha256, createHash('sha256').update(data).digest('hex'));
    assert.deepEqual(await readdir(dir), []);
  } finally { sync.mock.restore(); await rm(dir, { recursive: true, force: true }); }
});

test('partial writes are completed and write failures remove partial quarantine files', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'inspect-'));
  const probe = await open(join(dir, 'probe'), 'w');
  const prototype = Object.getPrototypeOf(probe) as { write: typeof probe.write };
  const original = prototype.write as unknown as (this: typeof probe, buffer: Uint8Array, offset?: number | null, length?: number | null) => Promise<{ bytesWritten: number; buffer: Uint8Array }>;
  await probe.close(); await rm(join(dir, 'probe'));
  const partial = mock.method(prototype, 'write', function (this: typeof probe, buffer: Uint8Array, offset?: number | null, length?: number | null) {
    return original.call(this, buffer, offset, Math.min(length ?? buffer.length, 1));
  } as typeof probe.write);
  try {
    const result = await receive([Buffer.from('abc')], dir);
    assert.equal(result.status, 'received');
    if (result.status === 'received') assert.equal((await readQuarantine(dir, result)).toString(), 'abc');
  } finally { partial.mock.restore(); }
  const failure = mock.method(prototype, 'write', async () => { throw new Error('write failed'); });
  try {
    assert.equal((await receive([Buffer.from('abc')], dir)).status, 'refused');
    assert.equal((await readdir(dir)).length, 1);
  } finally { failure.mock.restore(); await rm(dir, { recursive: true, force: true }); }
});

test('directory sync failure prevents a received result', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'inspect-'));
  const probe = await open(dir, 'r');
  const prototype = Object.getPrototypeOf(probe) as { sync: typeof probe.sync };
  const original = prototype.sync;
  await probe.close();
  const sync = mock.method(prototype, 'sync', async function (this: typeof probe) {
    if ((await this.stat()).isDirectory()) throw new Error('directory sync failed');
    return original.call(this);
  });
  try {
    const result = await receive([Buffer.from('complete')], dir);
    assert.equal(result.status, 'storage_failed');
    assert.deepEqual(await readdir(dir), []);
  } finally { sync.mock.restore(); await rm(dir, { recursive: true, force: true }); }
});

test('read failure cannot yield verified bytes', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'inspect-'));
  try {
    const receipt = await receive([Buffer.from('abc')], dir);
    assert.equal(receipt.status, 'received');
    if (receipt.status !== 'received') return;
    const probe = await open(join(dir, receipt.quarantineId), 'r');
    const prototype = Object.getPrototypeOf(probe) as { read: typeof probe.read };
    await probe.close();
    const failure = mock.method(prototype, 'read', async () => { throw new Error('read failed'); });
    try { await assert.rejects(readQuarantine(dir, receipt)); } finally { failure.mock.restore(); }
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('failed parent close releases the already opened child descriptor', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'inspect-'));
  const handles: Array<Awaited<ReturnType<typeof open>>> = [];
  let opened = 0;
  const injected = (async (...args: Parameters<typeof open>) => {
    const handle = await open(...args);
    handles.push(handle);
    if (++opened === 1) {
      const close = handle.close.bind(handle);
      let first = true;
      handle.close = async () => { await close(); if (first) { first = false; throw new Error('injected close'); } };
    }
    return handle;
  }) as typeof open;
  try {
    assert.equal((await receive([], dir, undefined, { open: injected, unlink })).status, 'refused');
    assert.equal(handles.length, 2);
    assert.ok(handles.every(handle => handle.fd === -1));
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('close and unlink failures are reported and cannot return received', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'inspect-'));
  try {
    const failFileClose = (async (...args: Parameters<typeof open>) => {
      const handle = await open(...args);
      if ((await handle.stat()).isFile()) {
        const close = handle.close.bind(handle);
        let first = true;
        handle.close = async () => { await close(); if (first) { first = false; throw new Error('injected file close'); } };
      }
      return handle;
    }) as typeof open;
    const closed = await receive([Buffer.from('x')], dir, undefined, { open: failFileClose, unlink });
    assert.equal(closed.status, 'storage_failed');
    assert.deepEqual(await readdir(dir), []);
    const failUnlink = (async () => { throw new Error('injected unlink'); }) as typeof unlink;
    const result = await receive([Buffer.alloc(2)], dir, 1, { open, unlink: failUnlink });
    assert.equal(result.status, 'refused');
    if (result.status === 'refused') assert.deepEqual(result.cleanupErrors, ['unlink_or_sync']);
    assert.equal((await readdir(dir)).length, 1);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('directory close failure is reported without returning received', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'inspect-'));
  const injected = (async (...args: Parameters<typeof open>) => {
    const handle = await open(...args);
    if (String(args[0]).endsWith(`/${dir.split('/').at(-1)}`)) {
      const close = handle.close.bind(handle);
      handle.close = async () => { await close(); throw new Error('injected directory close'); };
    }
    return handle;
  }) as typeof open;
  try {
    const result = await receive([Buffer.from('x')], dir, undefined, { open: injected, unlink });
    assert.equal(result.status, 'storage_failed');
    if (result.status === 'storage_failed') assert.deepEqual(result.cleanupErrors, ['directory_close']);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('quarantine read propagates file close failure', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'inspect-'));
  try {
    const receipt = await receive([Buffer.from('x')], dir);
    assert.equal(receipt.status, 'received');
    if (receipt.status !== 'received') return;
    const injected = (async (...args: Parameters<typeof open>) => {
      const handle = await open(...args);
      if ((await handle.stat()).isFile()) {
        const close = handle.close.bind(handle);
        handle.close = async () => { await close(); throw new Error('injected read close'); };
      }
      return handle;
    }) as typeof open;
    await assert.rejects(readQuarantine(dir, receipt, undefined, { open: injected, unlink }), /injected read close/);
  } finally { await rm(dir, { recursive: true, force: true }); }
});
