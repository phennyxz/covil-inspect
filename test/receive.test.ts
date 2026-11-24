import { strict as assert } from 'node:assert';
import { createHash } from 'node:crypto';
import { chmod, mkdtemp, open, readFile, readdir, rm, stat, symlink, writeFile } from 'node:fs/promises';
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
