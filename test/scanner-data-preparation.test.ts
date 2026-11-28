import { strict as assert } from 'node:assert';
import { spawnSync } from 'node:child_process';
import { chmod, mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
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
    assert.match(plan.stdout, /scan source --offline-vulnerabilities --download-offline-databases/);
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

test('ClamAV preparer validates FreshClam config, diagnoses failure classes, and cleans tracked stages and fixtures', { skip: process.getuid?.() === 0 }, async () => {
  const root = await mkdtemp(join(tmpdir(), 'covil-clam-prep-'));
  const mockBin = join(root, 'bin'), certSource = join(root, 'cert-source');
  await mkdir(mockBin); await mkdir(certSource);
  await writeFile(join(certSource, 'clamav.crt'), 'mock certificate fixture\n');
  const writeExecutable = async (name: string, source: string) => {
    const path = join(mockBin, name); await writeFile(path, source); await chmod(path, 0o755);
  };
  await writeExecutable('freshclam', [
    '#!/bin/bash', 'set -eu', 'args=" $* "',
    'if [[ "$args" == *"--config-file="* && "$args" == *"--version"* && -n "${MOCK_FRESHCLAM_PREFLIGHT_ERROR:-}" ]]; then printf "%s\\n" "$MOCK_FRESHCLAM_PREFLIGHT_ERROR" >&2; exit 2; fi',
    'if [[ "$args" == *"--config-file="* && "$args" == *"--stdout"* && -n "${MOCK_FRESHCLAM_UPDATE_ERROR:-}" ]]; then printf "%s\\n" "$MOCK_FRESHCLAM_UPDATE_ERROR" >&2; exit 2; fi',
    'if [[ "$args" == *"--version"* ]]; then printf "ClamAV 1.5.4\\n"; exit 0; fi',
    'config=', 'for arg in "$@"; do case "$arg" in --config-file=*) config=${arg#*=};; esac; done',
    'grep -q "^DatabaseDirectory " "$config"', 'grep -q "^CVDCertsDirectory " "$config"',
    'database=$(sed -n "s/^DatabaseDirectory //p" "$config")',
    ': > "$database/main.cvd"', ': > "$database/daily.cvd"', 'printf "mock update complete\\n"',
  ].join('\n'));
  await writeExecutable('sigtool', '#!/bin/bash\nprintf "ClamAV 1.5.4\\n"\nexit 0\n');
  await writeExecutable('clamscan', [
    '#!/bin/bash', 'if [[ "${1:-}" == --version ]]; then printf "ClamAV 1.5.4\\n"; exit 0; fi',
    'if [[ -n "${MOCK_CLAMSCAN_FAIL:-}" ]]; then printf "mock scanner failure\\n" >&2; exit 2; fi', 'exit 0',
  ].join('\n'));
  await writeExecutable('openssl', '#!/bin/bash\nexit 0\n');
  try {
    const run = (home: string, extra: Record<string, string> = {}) => spawnSync('/bin/bash', ['scripts/prepare-scanner-data.sh', '--apply', 'clamav'], {
      encoding: 'utf8', timeout: 15_000,
      env: { ...process.env, HOME: home, PATH: `${mockBin}:${process.env.PATH}`, COVIL_INSPECT_DATA_HOME: join(home, 'data'), COVIL_CLAMAV_CERTS_SOURCE: certSource, ...extra },
    });
    const successHome = join(root, 'success-home'); await mkdir(successHome);
    await mkdir(join(successHome, 'data', '.staging', 'clamav.stale'), { recursive: true });
    await writeFile(join(successHome, 'data', '.staging', 'clamav.stale', 'old-partial'), 'stale');
    const success = run(successHome);
    assert.equal(success.status, 0, `${success.stdout}\n${success.stderr}`);
    const staging = join(successHome, 'data', '.staging');
    assert.deepEqual(await readdir(staging), []);
    assert.deepEqual(await readdir(join(successHome, 'data', 'clamav', 'db')), ['daily.cvd', 'main.cvd']);

    for (const [label, error, expected] of [
      ['parse', 'ERROR: Parse error at config: Unknown option BrokenDirective', /configuração FreshClam/],
      ['open', "ERROR: Can't open/parse the config file", /abertura da configuração/],
      ['permission', 'ERROR: Permission denied opening config file', /permissões\/acesso/],
    ] as const) {
      const failedHome = join(root, `failed-${label}`); await mkdir(failedHome);
      const failed = run(failedHome, { MOCK_FRESHCLAM_PREFLIGHT_ERROR: error });
      assert.notEqual(failed.status, 0);
      assert.match(failed.stdout + failed.stderr, expected);
      assert.match(failed.stdout + failed.stderr, /UID efetivo=.*dono:modo config=/);
      assert.deepEqual(await readdir(join(failedHome, 'data', '.staging')), []);
      await assert.rejects(readFile(join(failedHome, 'data', 'metadata', 'clamav.json')), { code: 'ENOENT' });
    }

    for (const [label, error, expected] of [
      ['certificate', 'ERROR: CVD signature certificate verification failed', /certificado ou assinatura/],
      ['download', 'ERROR: download connection timed out', /download\/rede/],
    ] as const) {
      const failedHome = join(root, `failed-${label}-update`); await mkdir(failedHome);
      const failed = run(failedHome, { MOCK_FRESHCLAM_UPDATE_ERROR: error });
      assert.notEqual(failed.status, 0);
      assert.match(failed.stdout + failed.stderr, expected);
      assert.deepEqual(await readdir(join(failedHome, 'data', '.staging')), []);
      await assert.rejects(readFile(join(failedHome, 'data', 'metadata', 'clamav.json')), { code: 'ENOENT' });
    }

    const scanFailureHome = join(root, 'failed-scan-home'); await mkdir(scanFailureHome);
    const scanFailure = run(scanFailureHome, { MOCK_CLAMSCAN_FAIL: '1' });
    assert.notEqual(scanFailure.status, 0);
    assert.deepEqual(await readdir(join(scanFailureHome, 'data', '.staging')), []);
    await assert.rejects(readFile(join(scanFailureHome, 'data', 'metadata', 'clamav.json')), { code: 'ENOENT' });
  } finally { await rm(root, { recursive: true, force: true }); }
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
  const preparer = await readFile('scripts/prepare-scanner-data.sh', 'utf8');
  assert.match(preparer, /osv-scanner scan source --offline-vulnerabilities --download-offline-databases/);
  assert.match(preparer, /osv-scanner scan source --offline --offline-vulnerabilities --format=json/);
  assert.match(preparer, /freshclam --config-file="\$conf" --version/);
  assert.match(preparer, /CVDCertsDirectory \$stage\/certs/);
  assert.doesNotMatch(preparer, /stage=\$\(new_stage|fixture=\$\(make_empty_fixture/);
});
