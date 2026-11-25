import { strict as assert } from 'node:assert';
import { lstat, readFile, stat } from 'node:fs/promises';
import { join } from 'node:path';
import { test } from 'node:test';
import { withMaterializedFiles } from '../src/deterministic/materialize.js';

test('materializes private read-only copies and removes the workspace', async () => {
  const files = new Map([['nested/a.txt', Buffer.from('content')], ['empty', Buffer.alloc(0)]]);
  let path = '';
  await withMaterializedFiles(files, async dir => {
    path = dir;
    assert.equal((await stat(dir)).mode & 0o777, 0o700);
    assert.equal((await stat(join(dir, 'nested/a.txt'))).mode & 0o777, 0o400);
    assert.equal((await readFile(join(dir, 'nested/a.txt'))).toString(), 'content');
    assert.equal((await lstat(join(dir, 'empty'))).isSymbolicLink(), false);
  });
  await assert.rejects(stat(path), { code: 'ENOENT' });
  assert.equal(files.get('nested/a.txt')?.toString(), 'content');
});

test('rejects traversal and cleans workspace when consumer fails', async () => {
  for (const name of ['../escape', '/absolute', 'a/../b', 'a\\b', 'a//b']) await assert.rejects(withMaterializedFiles(new Map([[name, Buffer.from('x')]]), async () => {}));
  let path = '';
  await assert.rejects(withMaterializedFiles(new Map([['a', Buffer.from('x')]]), async dir => { path = dir; throw new Error('consumer failed'); }), /consumer failed/);
  await assert.rejects(stat(path), { code: 'ENOENT' });
});
