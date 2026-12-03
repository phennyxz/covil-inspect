import { strict as assert } from 'node:assert';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { test } from 'node:test';

test('Vertex config loader exports only validated non-secret settings and rejects credential fields', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'covil-vertex-config-'));
  const path = join(directory, 'vertex.json');
  try {
    await writeFile(path, JSON.stringify({ project: 'covil-inspect', location: 'global', model: 'gemini-3.8-flash' }));
    const valid = spawnSync(process.execPath, ['scripts/with-vertex-config.mjs', '--', process.execPath, '-e',
      'process.stdout.write(JSON.stringify([process.env.COVIL_GEMINI_PROJECT,process.env.COVIL_GEMINI_LOCATION,process.env.COVIL_GEMINI_MODEL,process.env.COVIL_COGNITIVE_ALLOW_PAID||""]))'],
    { cwd: process.cwd(), encoding: 'utf8', env: { ...process.env, COVIL_INSPECT_VERTEX_CONFIG: path } });
    assert.equal(valid.status, 0, valid.stderr);
    assert.deepEqual(JSON.parse(valid.stdout), ['covil-inspect', 'global', 'gemini-3.8-flash', '']);
    await writeFile(path, JSON.stringify({ project: 'covil-inspect', location: 'global', model: 'gemini-3.8-flash', credentials: 'must-not-be-accepted' }));
    const invalid = spawnSync(process.execPath, ['scripts/with-vertex-config.mjs', '--', process.execPath, '-e', 'process.exit(99)'],
      { cwd: process.cwd(), encoding: 'utf8', env: { ...process.env, COVIL_INSPECT_VERTEX_CONFIG: path } });
    assert.notEqual(invalid.status, 0);
    assert.match(invalid.stderr, /vertex_config_must_contain_only_project_location_model/);
    assert.equal(invalid.stderr.includes('must-not-be-accepted'), false);
    assert.equal((await readFile('.gitignore', 'utf8')).includes('.vertex.local.json'), true);
  } finally { await rm(directory, { recursive: true, force: true }); }
});
