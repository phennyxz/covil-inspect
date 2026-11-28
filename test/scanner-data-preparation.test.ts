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

test('all mode continues independent components and reports aggregate failure', async () => {
  const root = await mkdtemp(join(tmpdir(), 'covil-data-all-'));
  try {
    const fakeBin = join(root, 'bin'); await mkdir(fakeBin);
    await writeFile(join(fakeBin, 'id'), '#!/bin/sh\nprintf "0\\n"\n', { mode: 0o755 });
    const dataHome = join(root, 'not-created');
    const run = spawnSync('/bin/bash', ['scripts/prepare-scanner-data.sh', '--apply', 'all'], {
      encoding: 'utf8', env: { ...process.env, HOME: root, PATH: `${fakeBin}:${process.env.PATH}`, COVIL_INSPECT_DATA_HOME: dataHome },
    });
    assert.equal(run.status, 1, `${run.stdout}\n${run.stderr}`);
    for (const name of ['clamav', 'yara', 'osv-scanner', 'gitleaks', 'retirejs', 'semgrep']) {
      assert.match(run.stdout + run.stderr, new RegExp(`RESULTADO ${name}: FAIL`));
    }
    await assert.rejects(readFile(dataHome), { code: 'ENOENT' });
  } finally { await rm(root, { recursive: true, force: true }); }
});

test('ClamAV preparer snapshots system FreshClam bases without invoking FreshClam and cleans stages', { skip: process.getuid?.() === 0 }, async () => {
  const root = await mkdtemp(join(tmpdir(), 'covil-clam-prep-'));
  const mockBin = join(root, 'bin'), certSource = join(root, 'cert-source'), systemDb = join(root, 'system-db');
  await mkdir(mockBin); await mkdir(certSource); await mkdir(systemDb);
  await writeFile(join(certSource, 'clamav.crt'), 'mock certificate fixture\n');
  await writeFile(join(systemDb, 'main.cvd'), 'mock main database\n');
  await writeFile(join(systemDb, 'daily.cld'), 'mock daily database\n');
  const writeExecutable = async (name: string, source: string) => {
    const path = join(mockBin, name); await writeFile(path, source); await chmod(path, 0o755);
  };
  await writeExecutable('sigtool', '#!/bin/bash\nprintf "ClamAV 1.5.4\\n"\nexit 0\n');
  await writeExecutable('clamscan', [
    '#!/bin/bash', 'if [[ "${1:-}" == --version ]]; then printf "ClamAV 1.5.4\\n"; exit 0; fi',
    'args=" $* "', '[[ "$args" == *"--database="* && "$args" == *"--cvdcertsdir="* ]] || exit 3',
    'if [[ -n "${MOCK_CLAMSCAN_FAIL:-}" ]]; then printf "mock scanner failure\\n" >&2; exit 2; fi', 'exit 0',
  ].join('\n'));
  await writeExecutable('openssl', '#!/bin/bash\nexit 0\n');
  try {
    const run = (home: string, extra: Record<string, string> = {}) => spawnSync('/bin/bash', ['scripts/prepare-scanner-data.sh', '--apply', 'clamav'], {
      encoding: 'utf8', timeout: 15_000,
      env: { ...process.env, HOME: home, PATH: `${mockBin}:${process.env.PATH}`, COVIL_INSPECT_DATA_HOME: join(home, 'data'), COVIL_CLAMAV_CERTS_SOURCE: certSource, COVIL_CLAMAV_SYSTEM_DB: systemDb, ...extra },
    });
    const successHome = join(root, 'success-home'); await mkdir(successHome);
    await mkdir(join(successHome, 'data', '.staging', 'clamav.stale'), { recursive: true });
    await writeFile(join(successHome, 'data', '.staging', 'clamav.stale', 'old-partial'), 'stale');
    const success = run(successHome);
    assert.equal(success.status, 0, `${success.stdout}\n${success.stderr}`);
    const staging = join(successHome, 'data', '.staging');
    assert.deepEqual(await readdir(staging), []);
    assert.deepEqual(await readdir(join(successHome, 'data', 'clamav', 'db')), ['daily.cld', 'main.cvd']);
    const freshclam = await readFile(join(mockBin, 'freshclam')).catch(() => undefined);
    assert.equal(freshclam, undefined, 'snapshot local não deve chamar FreshClam nem duplicar download');

    const scanFailureHome = join(root, 'failed-scan-home'); await mkdir(scanFailureHome);
    const scanFailure = run(scanFailureHome, { MOCK_CLAMSCAN_FAIL: '1' });
    assert.notEqual(scanFailure.status, 0);
    assert.deepEqual(await readdir(join(scanFailureHome, 'data', '.staging')), []);
    await assert.rejects(readFile(join(scanFailureHome, 'data', 'metadata', 'clamav.json')), { code: 'ENOENT' });
  } finally { await rm(root, { recursive: true, force: true }); }
});

test('YARA pinned license is recognized from the canonical MIT text, not a title string', async () => {
  const root = await mkdtemp(join(tmpdir(), 'covil-mit-license-'));
  try {
    const license = join(root, 'LICENSE');
    await writeFile(license, [
      'Copyright (c) 2020 ReversingLabs',
      'Permission is hereby granted, free of charge, to any person obtaining a copy of',
      'to deal in the Software without restriction',
      'The above copyright notice and this permission notice shall be included',
      'THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND',
    ].join('\n'));
    assert.equal((await runHelper(['validate-mit-license', license])).status, 0);
    await writeFile(license, 'MIT License\nAll rights reserved.\n');
    assert.equal((await runHelper(['validate-mit-license', license])).status, 1);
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
    assert.equal((await runHelper(['validate-osv', osv, '--ecosystem', 'npm'])).status, 0);
    assert.equal((await runHelper(['validate-osv', osv, '--ecosystem', 'pypi'])).status, 1);
    await writeFile(zip, 'not a zip');
    assert.equal((await runHelper(['validate-osv', osv])).status, 1);
  } finally { await rm(root, { recursive: true, force: true }); }
});

test('OSV and Semgrep preparation validators reject empty or unproven coverage', async () => {
  const root = await mkdtemp(join(tmpdir(), 'covil-data-fixture-validation-'));
  try {
    const emptyOsv = join(root, 'empty-osv');
    await mkdir(join(emptyOsv, 'osv-scalibr', 'npm'), { recursive: true });
    assert.equal((await runHelper(['validate-osv', emptyOsv, '--ecosystem', 'npm'])).status, 1);

    const validSemgrep = join(root, 'semgrep.json');
    await writeFile(validSemgrep, JSON.stringify({ results: [
      { check_id: 'covil.javascript.dynamic-eval-indicator', path: '/tmp/positive-eval.js' },
      { check_id: 'covil.javascript.function-constructor-indicator', path: '/tmp/positive-function.js' },
    ] }));
    assert.equal((await runHelper(['validate-semgrep-result', validSemgrep])).status, 0);
    await writeFile(validSemgrep, JSON.stringify({ results: [] }));
    assert.equal((await runHelper(['validate-semgrep-result', validSemgrep])).status, 1);
    await writeFile(validSemgrep, JSON.stringify({ results: [
      { check_id: 'covil.javascript.dynamic-eval-indicator', path: '/tmp/negative.js' },
      { check_id: 'covil.javascript.function-constructor-indicator', path: '/tmp/positive-function.js' },
    ] }));
    assert.equal((await runHelper(['validate-semgrep-result', validSemgrep])).status, 1);

    const validOsvResult = join(root, 'osv-result.json');
    await writeFile(validOsvResult, JSON.stringify({ results: [{ source: { path: '/fixture/package-lock.json' }, packages: [{ package: { name: 'minimist', version: '1.2.8' } }] }] }));
    assert.equal((await runHelper(['validate-osv-result', validOsvResult])).status, 0);
    await writeFile(validOsvResult, JSON.stringify({ results: [] }));
    assert.equal((await runHelper(['validate-osv-result', validOsvResult])).status, 1);
  } finally { await rm(root, { recursive: true, force: true }); }
});

test('legacy component contracts map OSV and Retire data directories to their old v1 manifests and config variables', async () => {
  const home = '/tmp/covil-contract-fixture';
  const expected = [
    ['osv-scanner', 'osv', 'osv-scanner.json', 'COVIL_OSV_DB=/tmp/covil-contract-fixture/osv'],
    ['retirejs', 'retire', 'retirejs.json', 'COVIL_RETIRE_DB=/tmp/covil-contract-fixture/retire/jsrepository.json'],
  ] as const;
  for (const [component, directory, record, config] of expected) {
    const paths = await runHelper(['contract', '--home', home, '--component', component]);
    assert.equal(paths.status, 0, `${paths.stdout}\n${paths.stderr}`);
    const parsed = JSON.parse(paths.stdout) as { root: string; record: string; config: Record<string, string> };
    assert.equal(parsed.root, join(home, directory));
    assert.equal(parsed.record, join(home, 'metadata', record));
    assert.equal(Object.entries(parsed.config).map(([key, value]) => `${key}=${value}`).join('\n'), config);
  }
});

test('OSV preparation publishes to the contract path and survives persistence, a new diagnostic process, and runner verification', { skip: process.getuid?.() === 0 }, async () => {
  const root = await mkdtemp(join(tmpdir(), 'covil-data-cycle-osv-'));
  try {
    const home = join(root, 'home'), bin = join(root, 'bin'), data = join(root, 'data');
    await mkdir(home); await mkdir(bin);
    const writeExecutable = async (name: string, body: string) => writeFile(join(bin, name), `#!/bin/bash\nset -eu\n${body}\n`, { mode: 0o755 });
    const downloadMarker = join(root, 'downloaded');
    await writeExecutable('osv-scanner', [
      'if [[ "${1:-}" == --version ]]; then echo "osv-scanner version: 2.7.1"; exit 0; fi',
      'args=" $* "',
      'if [[ "$args" == *"--download-offline-databases"* ]]; then',
      '  mkdir -p "$OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY/osv-scalibr/npm"',
      `  python3 -c 'import sys,zipfile; z=zipfile.ZipFile(sys.argv[1], "w"); z.writestr("OSV-2026-1.json", """{"id":"OSV-2026-1"}"""); z.close()' "$OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY/osv-scalibr/npm/all.zip"`,
      `  printf downloaded >> '${downloadMarker}'`,
      '  exit 0',
      'fi',
      'fixture="${@: -1}"',
      'python3 - "$fixture" <<\'PY\'',
      'import json,sys',
      'print(json.dumps({"results":[{"source":{"path":sys.argv[1]+"/package-lock.json"},"packages":[{"package":{"name":"minimist","version":"1.2.8"},"vulnerabilities":[]}]}]}))',
      'PY',
    ].join('\n'));
    const env = { ...process.env, HOME: home, PATH: `${bin}:${process.env.PATH}`, COVIL_INSPECT_DATA_HOME: data };
    const prep = spawnSync('/bin/bash', ['scripts/prepare-scanner-data.sh', '--apply', 'osv-scanner'], { encoding: 'utf8', env, timeout: 20_000 });
    assert.equal(prep.status, 0, `${prep.stdout}\n${prep.stderr}`);
    assert.equal(await readFile(downloadMarker, 'utf8'), 'downloaded');
    await assert.rejects(readFile(join(data, 'osv-scanner')), { code: 'ENOENT' });
    assert.ok((await readFile(join(data, 'metadata', 'osv-scanner.json'), 'utf8')).includes('covil-scanner-data-v1'));

    const loaded = spawnSync('/bin/bash', ['-c', 'source scripts/scanner-data-config.sh; covil_load_scanner_data_config scripts; printf "%s\\n" "$COVIL_OSV_DB"'], { encoding: 'utf8', env: { ...process.env, HOME: home, PATH: `${bin}:${process.env.PATH}` } });
    assert.equal(loaded.status, 0, `${loaded.stdout}\n${loaded.stderr}`);
    assert.equal(loaded.stdout.trim(), join(data, 'osv'));

    const diagnostic = spawnSync('/bin/bash', ['scripts/check-dependencies.sh'], { encoding: 'utf8', env: { ...process.env, HOME: home, PATH: `${bin}:${process.env.PATH}` }, timeout: 20_000 });
    assert.match(diagnostic.stdout, /OSV-Scanner: diretório de base configurado e legível/);
    assert.match(diagnostic.stdout, /osv-scanner: proveniência e tamanhos conferem/);
    const contractCheck = spawnSync('python3', [helper, 'check-contract-config', '--home', data, '--component', 'osv-scanner'], { encoding: 'utf8', env: { ...process.env, COVIL_INSPECT_DATA_HOME: join(data), COVIL_OSV_DB: join(data, 'osv') } });
    assert.equal(contractCheck.status, 0, `${contractCheck.stdout}\n${contractCheck.stderr}`);

    const reused = spawnSync('/bin/bash', ['scripts/prepare-scanner-data.sh', '--apply', 'osv-scanner'], { encoding: 'utf8', env, timeout: 20_000 });
    assert.equal(reused.status, 0, `${reused.stdout}\n${reused.stderr}`);
    assert.equal(await readFile(downloadMarker, 'utf8'), 'downloaded', 'uma base npm íntegra deve ser reutilizada sem download');

    const verified = spawnSync('/bin/bash', ['scripts/run-operational-round.sh', '--verify-only', 'osv-scanner'], { encoding: 'utf8', env, timeout: 20_000 });
    assert.equal(verified.status, 0, `${verified.stdout}\n${verified.stderr}`);
    assert.match(verified.stdout, /Integridade, conteúdo e mapeamento contratual verificados: osv-scanner/);
  } finally { await rm(root, { recursive: true, force: true }); }
});

test('Retire.js data from the prior v1 preparation is revalidated and reused; tampering is reported without replacement', { skip: process.getuid?.() === 0 }, async () => {
  const root = await mkdtemp(join(tmpdir(), 'covil-data-cycle-retire-'));
  try {
    const home = join(root, 'home'), bin = join(root, 'bin'), data = join(root, 'data'), retire = join(data, 'retire');
    await mkdir(home); await mkdir(bin); await mkdir(retire, { recursive: true });
    const repository = join(retire, 'jsrepository.json');
    await writeFile(repository, JSON.stringify({ jquery: { vulnerabilities: [], extractors: {} } }));
    await writeFile(join(retire, 'LICENSE.md'), 'Apache License 2.0\n');
    const record = spawnSync('python3', [helper, 'record', '--root', retire, '--output', join(data, 'metadata', 'retirejs.json'), '--component', 'retirejs', '--source', 'pinned prior v1 fixture', '--version', '6.1.2/da66c52a5a5a60f949d19adc04c0bd8ea38a24b9', '--license', 'Apache-2.0'], { encoding: 'utf8' });
    assert.equal(record.status, 0, `${record.stdout}\n${record.stderr}`);
    const curlMarker = join(root, 'curl-called');
    await writeFile(join(bin, 'curl'), `#!/bin/sh\nprintf called >> '${curlMarker}'\nexit 99\n`, { mode: 0o755 });
    await writeFile(join(bin, 'node'), '#!/bin/sh\nif [ "$1" = "node_modules/retire/lib/cli.js" ]; then echo 6.1.2; exit 0; fi\nexit 2\n', { mode: 0o755 });
    const env = { ...process.env, HOME: home, PATH: `${bin}:${process.env.PATH}`, COVIL_INSPECT_DATA_HOME: data };
    const prepared = spawnSync('/bin/bash', ['scripts/prepare-scanner-data.sh', '--apply', 'retirejs'], { encoding: 'utf8', env, timeout: 20_000 });
    assert.equal(prepared.status, 0, `${prepared.stdout}\n${prepared.stderr}`);
    assert.match(prepared.stdout, /Retire\.js: snapshot fixado e proveniência já válidos/);
    await assert.rejects(readFile(curlMarker), { code: 'ENOENT' });
    const loaded = spawnSync('/bin/bash', ['-c', 'source scripts/scanner-data-config.sh; covil_load_scanner_data_config scripts; printf "%s\\n" "$COVIL_RETIRE_DB"'], { encoding: 'utf8', env: { ...process.env, HOME: home } });
    assert.equal(loaded.status, 0, `${loaded.stdout}\n${loaded.stderr}`);
    assert.equal(loaded.stdout.trim(), join(data, 'retire', 'jsrepository.json'));
    const diagnostic = spawnSync('/bin/bash', ['scripts/check-dependencies.sh'], { encoding: 'utf8', env: { ...process.env, HOME: home, PATH: `${bin}:${process.env.PATH}` }, timeout: 20_000 });
    assert.match(diagnostic.stdout, /Retire\.js: base local configurada e legível/);
    assert.match(diagnostic.stdout, /retirejs: proveniência e tamanhos conferem/);
    const verified = spawnSync('/bin/bash', ['scripts/run-operational-round.sh', '--verify-only', 'retirejs'], { encoding: 'utf8', env, timeout: 20_000 });
    assert.equal(verified.status, 0, `${verified.stdout}\n${verified.stderr}`);

    await writeFile(repository, '{}');
    const tampered = spawnSync('/bin/bash', ['scripts/prepare-scanner-data.sh', '--apply', 'retirejs'], { encoding: 'utf8', env, timeout: 20_000 });
    assert.notEqual(tampered.status, 0);
    assert.match(tampered.stderr, /tamanho divergente: jsrepository\.json/);
    assert.equal(await readFile(repository, 'utf8'), '{}', 'o dado adulterado é preservado para análise, não substituído silenciosamente');
  } finally { await rm(root, { recursive: true, force: true }); }
});

test('Semgrep reuses prior hashes only after rerunning positive and negative controls', { skip: process.getuid?.() === 0 }, async () => {
  const root = await mkdtemp(join(tmpdir(), 'covil-semgrep-reuse-'));
  try {
    const home = join(root, 'home'), bin = join(root, 'bin'), data = join(root, 'data'), rules = join(data, 'semgrep');
    await mkdir(home); await mkdir(bin); await mkdir(rules, { recursive: true });
    await writeFile(join(rules, 'semgrep-hom003.yml'), await readFile('rules/semgrep-hom003.yml'));
    await writeFile(join(rules, 'LICENSE-MIT.txt'), await readFile('rules/LICENSE-MIT.txt'));
    const record = spawnSync('python3', [helper, 'record', '--root', rules, '--output', join(data, 'metadata', 'semgrep.json'), '--component', 'semgrep', '--source', 'local prior v1 fixture', '--version', '1.187.0', '--license', 'MIT'], { encoding: 'utf8' });
    assert.equal(record.status, 0, `${record.stdout}\n${record.stderr}`);
    const scanLog = join(root, 'semgrep-scans.log');
    await writeFile(join(bin, 'semgrep'), [
      '#!/bin/bash', 'set -eu',
      'if [[ " $* " == *" --version "* ]]; then echo "semgrep 1.187.0"; exit 0; fi',
      'target="${@: -1}"',
      `printf '%s\\n' "$target" >> '${scanLog}'`,
      'test -s "$target/positive-eval.js"', 'test -s "$target/positive-function.js"',
      'test -s "$target/negative.js"', 'test -s "$target/negative.ts"',
      'python3 - "$target" <<\'PY\'',
      'import json,sys,os',
      'p=sys.argv[1]',
      'print(json.dumps({"results":[{"check_id":"covil.javascript.dynamic-eval-indicator","path":os.path.join(p,"positive-eval.js")},{"check_id":"covil.javascript.function-constructor-indicator","path":os.path.join(p,"positive-function.js")}]}))',
      'PY',
    ].join('\n'), { mode: 0o755 });
    const env = { ...process.env, HOME: home, PATH: `${bin}:${process.env.PATH}`, COVIL_INSPECT_DATA_HOME: data };
    const reuse = spawnSync('/bin/bash', ['scripts/prepare-scanner-data.sh', '--apply', 'semgrep'], { encoding: 'utf8', env, timeout: 20_000 });
    assert.equal(reuse.status, 0, `${reuse.stdout}\n${reuse.stderr}`);
    const scans = (await readFile(scanLog, 'utf8')).trim().split('\n');
    assert.ok(scans.length >= 2, 'revalidação no reuso e no persist deve executar o scanner');
    assert.ok(scans.every(path => path.includes('/fixture.') && path.includes('/targets')));
  } finally { await rm(root, { recursive: true, force: true }); }
});

test('all preparation defers persistence so existing Semgrep controls run once at final configuration publication', { skip: process.getuid?.() === 0 }, async () => {
  const root = await mkdtemp(join(tmpdir(), 'covil-data-all-semgrep-'));
  try {
    const home = join(root, 'home'), bin = join(root, 'bin'), data = join(root, 'data'), rules = join(data, 'semgrep');
    await mkdir(home); await mkdir(bin); await mkdir(rules, { recursive: true });
    await writeFile(join(rules, 'semgrep-hom003.yml'), await readFile('rules/semgrep-hom003.yml'));
    await writeFile(join(rules, 'LICENSE-MIT.txt'), await readFile('rules/LICENSE-MIT.txt'));
    const record = spawnSync('python3', [helper, 'record', '--root', rules, '--output', join(data, 'metadata', 'semgrep.json'), '--component', 'semgrep', '--source', 'local prior v1 fixture', '--version', '1.187.0', '--license', 'MIT'], { encoding: 'utf8' });
    assert.equal(record.status, 0, `${record.stdout}\n${record.stderr}`);
    for (const tool of ['sigtool', 'clamscan', 'yara', 'osv-scanner', 'gitleaks']) {
      await writeFile(join(bin, tool), '#!/bin/sh\necho incompatible-fixture-version\nexit 0\n', { mode: 0o755 });
    }
    await writeFile(join(bin, 'node'), '#!/bin/sh\necho incompatible-fixture-version\nexit 0\n', { mode: 0o755 });
    const scanLog = join(root, 'scan-count.log');
    await writeFile(join(bin, 'semgrep'), [
      '#!/bin/bash', 'set -eu',
      'if [[ " $* " == *" --version "* ]]; then echo "1.187.0"; exit 0; fi',
      `printf 'scan\\n' >> '${scanLog}'`,
      'target="${@: -1}"',
      'test -s "$target/positive-eval.js"', 'test -s "$target/positive-function.js"',
      'test -s "$target/negative.js"', 'test -s "$target/negative.ts"',
      'python3 - "$target" <<\'PY\'',
      'import json,sys,os', 'p=sys.argv[1]',
      'print(json.dumps({"results":[{"check_id":"covil.javascript.dynamic-eval-indicator","path":os.path.join(p,"positive-eval.js")},{"check_id":"covil.javascript.function-constructor-indicator","path":os.path.join(p,"positive-function.js")}]}))',
      'PY',
    ].join('\n'), { mode: 0o755 });
    const env = { ...process.env, HOME: home, PATH: `${bin}:${process.env.PATH}`, COVIL_INSPECT_DATA_HOME: data };
    const prepared = spawnSync('/bin/bash', ['scripts/prepare-scanner-data.sh', '--apply', 'all'], { encoding: 'utf8', env, timeout: 30_000 });
    assert.equal(prepared.status, 1, `${prepared.stdout}\n${prepared.stderr}`);
    assert.equal((await readFile(scanLog, 'utf8')).trim().split('\n').length, 2, 'Semgrep rules validate once during reuse and once while final config is published, not once per scanner');
    assert.match(await readFile(join(home, '.local/share/covil-inspect/scanner-data.env'), 'utf8'), /COVIL_SEMGREP_RULES=/);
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
  const round = await readFile('src/deterministic/local-round.ts', 'utf8');
  const operationalTest = await readFile('test/operational-round.test.ts', 'utf8');
  const dataValidator = await readFile('scripts/scanner-data-utils.py', 'utf8');
  const executor = await readFile('src/deterministic/executor.ts', 'utf8');
  assert.match(runner, /--full-hash/);
  assert.match(runner, /COVIL_RUN_REAL_SCANS=1/);
  assert.match(runner, /--inspector/);
  assert.match(runner, /COVIL_RUN_REAL_INSPECTOR/);
  assert.match(round, /onlyInspector/);
  assert.match(operationalTest, /HOM003_INSPECTOR_DIAGNOSTICS/);
  assert.match(dataValidator, /daily\.cvd/);
  assert.match(executor, /request\.databaseDirectory, '\/db'/);
  assert.match(executor, /request\.certificateDirectory, '\/etc\/clamav\/certs'/);
  assert.match(executor, /'--unshare-all'/);
  const preparer = await readFile('scripts/prepare-scanner-data.sh', 'utf8');
  assert.match(preparer, /osv-scanner scan source --data-source=native --offline-vulnerabilities --download-offline-databases/);
  assert.match(preparer, /osv-scanner scan source --data-source=native --offline --offline-vulnerabilities --all-packages --format=json/);
  assert.match(preparer, /COVIL_CLAMAV_SYSTEM_DB:-\/var\/lib\/clamav/);
  assert.match(preparer, /sigtool --info=/);
  assert.doesNotMatch(preparer, /freshclam --config-file/);
  assert.match(preparer, /--ecosystem npm/);
  assert.match(preparer, /positive-eval\.js/);
  assert.match(preparer, /validate-semgrep-result/);
  assert.doesNotMatch(preparer, /stage=\$\(new_stage|fixture=\$\(make_empty_fixture/);
});
