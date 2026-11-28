import { strict as assert } from 'node:assert';
import { spawnSync } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

const helper = 'scripts/scanner-data-utils.py';

async function runHelper(args: string[]) {
  return spawnSync('python3', [helper, ...args], { encoding: 'utf8', timeout: 30_000 });
}

test('scanner data preparation defaults to a no-write plan and requires explicit update authorization', async () => {
  const parent = await mkdtemp(join(tmpdir(), 'covil-data-plan-'));
  try {
    const dataHome = join(parent, 'will-not-be-created');
    const plan = spawnSync('/bin/bash', ['scripts/prepare-scanner-data.sh', 'all'], {
      encoding: 'utf8', env: { ...process.env, COVIL_INSPECT_DATA_HOME: dataHome },
    });
    assert.equal(plan.status, 0, `${plan.stdout}\n${plan.stderr}`);
    assert.match(plan.stdout, /Plano apenas/);
    assert.match(plan.stdout, /--download-offline-databases/);
    assert.match(plan.stdout, /Gitleaks .*sem aquisição/);
    await assert.rejects(readFile(dataHome), { code: 'ENOENT' });

    const updateWithoutApply = spawnSync('/bin/bash', ['scripts/prepare-scanner-data.sh', '--update', 'osv-scanner'], {
      encoding: 'utf8', env: { ...process.env, COVIL_INSPECT_DATA_HOME: dataHome },
    });
    assert.equal(updateWithoutApply.status, 2);
    await assert.rejects(readFile(dataHome), { code: 'ENOENT' });
    const invalidUpdate = spawnSync('/bin/bash', ['scripts/prepare-scanner-data.sh', '--apply', '--update', 'yara'], {
      encoding: 'utf8', env: { ...process.env, COVIL_INSPECT_DATA_HOME: dataHome },
    });
    assert.equal(invalidUpdate.status, 2);
    await assert.rejects(readFile(dataHome), { code: 'ENOENT' });
  } finally { await rm(parent, { recursive: true, force: true }); }
});

test('YARA snapshot bundle expands includes and rejects traversal and cycles', async () => {
  const root = await mkdtemp(join(tmpdir(), 'covil-yara-bundle-'));
  try {
    const source = join(root, 'source');
    await mkdir(join(source, 'nested'), { recursive: true });
    await writeFile(join(source, 'main.yar'), 'include "nested/part.yara"\nrule local_main { condition: true }\n');
    await writeFile(join(source, 'nested/part.yara'), 'rule included_part { condition: true }\n');
    const output = join(root, 'rules.yar'), manifest = join(root, 'sources.json');
    const bundled = await runHelper(['bundle-yara', '--source', source, '--output', output, '--manifest', manifest]);
    assert.equal(bundled.status, 0, `${bundled.stdout}\n${bundled.stderr}`);
    const text = await readFile(output, 'utf8');
    assert.match(text, /rule local_main/);
    assert.match(text, /rule included_part/);
    assert.doesNotMatch(text, /^\s*include\s/m);
    const sourceRecord = JSON.parse(await readFile(manifest, 'utf8')) as { commit: string; files: Record<string, string> };
    assert.equal(sourceRecord.commit, 'e0a0be54aa1e11ccfd6854e4f19e9476f328fd84');
    assert.deepEqual(Object.keys(sourceRecord.files).sort(), ['main.yar', 'nested/part.yara']);

    await writeFile(join(source, 'main.yar'), 'include "../../outside.yar"\n');
    const traversal = await runHelper(['bundle-yara', '--source', source, '--output', output, '--manifest', manifest]);
    assert.equal(traversal.status, 1);
    await writeFile(join(source, 'main.yar'), 'include "nested/part.yara"\n');
    await writeFile(join(source, 'nested/part.yara'), 'include "../main.yar"\n');
    const cycle = await runHelper(['bundle-yara', '--source', source, '--output', output, '--manifest', manifest]);
    assert.equal(cycle.status, 1);
  } finally { await rm(root, { recursive: true, force: true }); }
});

test('scanner data provenance verifies hashes and rejects post-preparation tampering', async () => {
  const root = await mkdtemp(join(tmpdir(), 'covil-data-record-'));
  try {
    const data = join(root, 'retire');
    await mkdir(data);
    await writeFile(join(data, 'jsrepository.json'), JSON.stringify({ jquery: { vulnerabilities: [], extractors: {} } }));
    const record = join(root, 'retire.json');
    const made = await runHelper(['record', '--root', data, '--output', record, '--component', 'retirejs', '--source', 'https://example.invalid/pinned-commit', '--version', '6.1.2/test-commit', '--license', 'Apache-2.0']);
    assert.equal(made.status, 0, `${made.stdout}\n${made.stderr}`);
    const verified = await runHelper(['verify', '--root', data, '--record', record, '--component', 'retirejs', '--full-hash']);
    assert.equal(verified.status, 0, `${verified.stdout}\n${verified.stderr}`);
    await writeFile(join(data, 'jsrepository.json'), '{}');
    const tampered = await runHelper(['verify', '--root', data, '--record', record, '--component', 'retirejs', '--full-hash']);
    assert.equal(tampered.status, 1);
  } finally { await rm(root, { recursive: true, force: true }); }
});

test('Retire.js and OSV cache validators reject malformed data and accept controlled fixtures', async () => {
  const root = await mkdtemp(join(tmpdir(), 'covil-data-format-'));
  try {
    const retire = join(root, 'jsrepository.json');
    await writeFile(retire, JSON.stringify({ pkg: { vulnerabilities: [], extractors: {} } }));
    assert.equal((await runHelper(['validate-retire', retire])).status, 0);
    await writeFile(retire, JSON.stringify({ pkg: { vulnerabilities: [] } }));
    assert.equal((await runHelper(['validate-retire', retire])).status, 1);

    const osv = join(root, 'osv');
    await mkdir(join(osv, 'osv-scalibr', 'npm'), { recursive: true });
    const zip = join(osv, 'osv-scalibr', 'npm', 'all.zip');
    const created = spawnSync('python3', ['-c', 'import zipfile,sys; z=zipfile.ZipFile(sys.argv[1],"w"); z.writestr("OSV-2026-1.json","{}")', zip], { encoding: 'utf8' });
    assert.equal(created.status, 0);
    assert.equal((await runHelper(['validate-osv', osv])).status, 0);
    await writeFile(zip, 'not a zip');
    assert.equal((await runHelper(['validate-osv', osv])).status, 1);
  } finally { await rm(root, { recursive: true, force: true }); }
});

test('saved scanner configuration is parsed as data and explicit environment wins', async () => {
  const root = await mkdtemp(join(tmpdir(), 'covil-data-config-'));
  try {
    const home = join(root, 'home');
    const configDir = join(home, '.local', 'share', 'covil-inspect');
    await mkdir(configDir, { recursive: true });
    await writeFile(join(configDir, 'scanner-data.env'), 'COVIL_INSPECT_DATA_HOME=' + join(root, 'chosen data') + '\nCOVIL_YARA_RULES=/tmp/rules path=one.yar\n');
    const code = String.raw`source scripts/scanner-data-config.sh; covil_load_scanner_data_config scripts; printf '%s\n%s\n' "$COVIL_YARA_RULES" "$COVIL_INSPECT_DATA_HOME"`;
    const chosen = join(root, 'chosen data');
    const loaded = spawnSync('/bin/bash', ['-c', code], { encoding: 'utf8', env: { ...process.env, HOME: home, COVIL_YARA_RULES: 'operator override' } });
    assert.equal(loaded.status, 0, `${loaded.stdout}\n${loaded.stderr}`);
    assert.deepEqual(loaded.stdout.trim().split('\n'), ['operator override', chosen]);
    await writeFile(join(configDir, 'scanner-data.env'), 'UNKNOWN_KEY=$(touch ' + join(root, 'executed') + ')\n');
    const rejected = spawnSync('/bin/bash', ['-c', 'source scripts/scanner-data-config.sh; covil_load_scanner_data_config scripts'], { encoding: 'utf8', env: { ...process.env, HOME: home } });
    assert.equal(rejected.status, 1);
    await assert.rejects(readFile(join(root, 'executed')), { code: 'ENOENT' });
  } finally { await rm(root, { recursive: true, force: true }); }
});

test('runner keeps the executor data destinations fixed and revalidates complete provenance first', async () => {
  const runner = await readFile('scripts/run-operational-round.sh', 'utf8');
  const executor = await readFile('src/deterministic/executor.ts', 'utf8');
  assert.match(runner, /--full-hash/);
  assert.match(runner, /COVIL_RUN_REAL_SCANS=1/);
  assert.match(runner, /daily\.cvd/);
  assert.match(executor, /request\.databaseDirectory, '\/db'/);
  assert.match(executor, /request\.certificateDirectory, '\/etc\/clamav\/certs'/);
  assert.match(executor, /'--unshare-all'/);
});
