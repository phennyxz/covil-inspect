import { strict as assert } from 'node:assert';
import { createHash } from 'node:crypto';
import { mkdtemp, readFile, readdir, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { receive } from '../src/receive.js';

test('preserves and hashes exact bytes, including at the limit', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'inspect-'));
  try {
    const bytes = Buffer.from([0, 255, 3, 10]);
    const result = await receive([bytes.subarray(0, 2), bytes.subarray(2)], dir, bytes.length);
    assert.equal(result.status, 'received');
    if (result.status !== 'received') return;
    assert.deepEqual(await readFile(join(dir, result.quarantineId)), bytes);
    assert.equal(result.sha256, createHash('sha256').update(bytes).digest('hex'));
    assert.equal((await stat(join(dir, result.quarantineId))).mode & 0o777, 0o600);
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
