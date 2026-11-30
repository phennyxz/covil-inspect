import { strict as assert } from 'node:assert';
import { spawnSync } from 'node:child_process';
import { createHash, createPublicKey } from 'node:crypto';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { ingest } from '../src/ingest.js';
import { readQuarantine } from '../src/receive.js';
import { readZip } from '../src/zip.js';
import { analyzeCapabilities, analyzeText } from '../src/deterministic/local-analysis.js';
import { validateSdp } from '../src/sdp.js';
import { verifySdpSignature } from '../src/signature.js';

const publicKey = createPublicKey({ key: Buffer.from('302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a', 'hex'), format: 'der', type: 'spki' });
interface DetectionExpectation { mode: string; inspector?: string; category?: string; values?: string[]; value?: string; path?: string; line?: number; declared?: boolean; ca?: string }
interface Control { id: string; file: string; sha256: string; bytes: number; title: string; ingestion: { status: string; reason: string }; expected: DetectionExpectation & { additionalExpectations?: DetectionExpectation[] } }

test('control VLG generation is reproducible and manifest hashes match committed packages', async () => {
  const generated = spawnSync(process.execPath, ['scripts/generate-control-vlgs.mjs', '--check'], { encoding: 'utf8' });
  assert.equal(generated.error, undefined, generated.error?.message);
  assert.equal(generated.status, 0, `${generated.stdout}\n${generated.stderr}`);
  const manifest = JSON.parse(await readFile('test/controls/manifest.json', 'utf8')) as { schemaVersion: string; testIdentity: { keyId: string }; controls: Control[] };
  assert.equal(manifest.schemaVersion, 'covil-inspect-control-vlgs-v1');
  assert.equal(manifest.controls.length, 14);
  assert.equal(new Set(manifest.controls.map(control => control.id)).size, 14);
  assert.equal(manifest.controls.find(control => control.id === 'CTRL-011')?.expected.value, 'rules.covil.javascript.dynamic-eval-indicator');
  assert.deepEqual(manifest.controls.find(control => control.id === 'CTRL-014')?.expected.additionalExpectations?.map(item => [item.inspector, item.category, item.value, item.path, item.line]), [['covil-ast', 'capability-reference', 'sensors.camera', 'src/capability.js', 2]]);
  for (const control of manifest.controls) {
    const bytes = await readFile(join('test/controls', control.file));
    assert.equal(bytes.length, control.bytes, `${control.id} size`);
    assert.equal(createHash('sha256').update(bytes).digest('hex'), control.sha256, `${control.id} package hash`);
  }
  assert.match(manifest.testIdentity.keyId, /^ed25519-sha256:[a-f0-9]{64}$/);
});

test('all controls exercise their expected HOM-002 result and preserve original quarantine bytes', async () => {
  const manifest = JSON.parse(await readFile('test/controls/manifest.json', 'utf8')) as { testIdentity: { subjectId: string; keyId: string }; controls: Control[] };
  for (const control of manifest.controls) {
    const bytes = await readFile(join('test/controls', control.file));
    const directory = await mkdtemp(join(tmpdir(), `covil-${control.id.toLowerCase()}-test-`));
    try {
      const state = control.expected.ca === 'revoked' ? 'revoked' : 'active';
      const result = await ingest([bytes], directory, { lookup: async keyId => keyId === manifest.testIdentity.keyId ? { status: 'found', state, subjectId: manifest.testIdentity.subjectId, publicKey } : { status: 'unknown' } });
      assert.equal(result.status, control.ingestion.status, control.id);
      if ('reason' in result) assert.equal(result.reason, control.ingestion.reason, control.id);
      if (!('receipt' in result)) throw new Error(`${control.id}: fixture did not produce a complete quarantine receipt`);
      assert.deepEqual(await readQuarantine(directory, result.receipt), bytes, `${control.id} original bytes`);
      if (result.status === 'ready' && ['CTRL-012', 'CTRL-013', 'CTRL-014'].includes(control.id)) {
        const files = await readZip(bytes);
        const gameManifest = JSON.parse(files.get('manifest.json')!.toString('utf8')) as { capabilities: { required: string[]; optional: string[] } };
        const declared = new Set([...gameManifest.capabilities.required, ...gameManifest.capabilities.optional]);
        const astFindings = analyzeCapabilities(files, declared).findings;
        const textFindings = analyzeText(files).findings;
        for (const expected of [control.expected, ...(control.expected.additionalExpectations ?? [])]) {
          if (expected.inspector === 'covil-ast') {
            assert.ok(astFindings.some(item => item.value === expected.value && item.location.path === expected.path && item.location.line === expected.line && item.declared === expected.declared), `${control.id}:ast`);
          } else if (expected.inspector === 'text') {
            for (const value of expected.values ?? [expected.value!]) assert.ok(textFindings.some(item => item.kind === expected.category && item.value === value && item.location.path === expected.path), `${control.id}:${value}`);
          }
        }
      }
    } finally { await rm(directory, { recursive: true, force: true }); }
  }
});

test('external scanner controls contain only their declared inert test signals', async () => {
  const payload = async (id: string) => readZip(await readFile(`test/controls/vlgs/${id}.vlg`));
  const altered = await payload('CTRL-002');
  const alteredInventory = JSON.parse(altered.get('integrity.json')!.toString('utf8')) as { files: Array<{ path: string; sha256: string }> };
  const signedIndex = alteredInventory.files.find(item => item.path === 'index.html')!;
  assert.notEqual(createHash('sha256').update(altered.get('index.html')!).digest('hex'), signedIndex.sha256);

  const invalidSignature = await payload('CTRL-003');
  const invalidSdp = validateSdp(invalidSignature);
  assert.equal(verifySdpSignature(invalidSdp.inventoryBytes, invalidSdp.signature!, publicKey), false);

  const ofpi = await payload('CTRL-005');
  assert.ok(ofpi.has('assets/uninventoried-control.txt'));
  const ofpiInventory = JSON.parse(ofpi.get('integrity.json')!.toString('utf8')) as { files: Array<{ path: string }> };
  assert.equal(ofpiInventory.files.some(item => item.path === 'assets/uninventoried-control.txt'), false);

  const eicar = await payload('CTRL-006');
  assert.match(eicar.get('assets/eicar.com.txt')!.toString('ascii'), /^X5O!P%@AP/);
  const yara = await payload('CTRL-007');
  assert.match(yara.get('assets/yara-marker.txt')!.toString(), /COVIL_YARA_CONTROL_MARKER_007/);
  const osv = await payload('CTRL-008');
  assert.equal(JSON.parse(osv.get('package-lock.json')!.toString('utf8')).packages['node_modules/minimist'].version, '1.2.5');
  const gitleaks = await payload('CTRL-009');
  const syntheticToken = gitleaks.get('assets/synthetic-credential.txt')!.toString().trim();
  assert.match(syntheticToken, /^ghp_[a-f0-9]{36}$/);
  const suffix = syntheticToken.slice(4), unique = [...new Set(suffix)];
  const entropy = unique.reduce((sum, character) => { const probability = [...suffix].filter(item => item === character).length / suffix.length; return sum - probability * Math.log2(probability); }, 0);
  assert.ok(entropy > 3, `Gitleaks native rule entropy ${entropy}`);
  assert.equal(suffix.includes('abcdefghijklmnopqrstuvwxyz'), false);
  assert.equal(gitleaks.get('assets/synthetic-credential.txt')!.toString().trim().split('\n').length, 1);
  const retire = await payload('CTRL-010');
  assert.match(retire.get('assets/jquery-1.8.3.min.js')!.toString(), /TEST-ONLY.*inert text, not executable/);
  const semgrep = await payload('CTRL-011');
  assert.match(semgrep.get('src/unsafe.js')!.toString(), /eval\("synthetic constant"\)/);
});

test('control scanner content stays inert, test-only YARA is separate, and expected synthetic secret is not logged by runner', async () => {
  const y = await readFile('test/controls/rules/CTRL-007.yar', 'utf8');
  assert.match(y, /synthetic control-only rule, never production rules/i);
  const runner = await readFile('scripts/run-control-battery.mjs', 'utf8');
  assert.match(runner, /secretMustNotAppear/);
  assert.doesNotMatch(runner, /stdout\.toString|stderr\.toString|process\.env\)/);
  const generatedSource = await readFile('scripts/control-vlgs.mjs', 'utf8');
  assert.match(generatedSource, /TEST-ONLY: source is never executed/);
  assert.match(generatedSource, /TEST-ONLY library marker/);
  assert.match(generatedSource, /CONTROL_009_TOKEN/);
  assert.match(generatedSource, /X5O!P%@AP/);
  assert.doesNotMatch(generatedSource, /fetch\(|spawn\(|exec\(/);
});

test('control runner supports individual controls and reports local partial coverage consistently', () => {
  const one = spawnSync(process.execPath, ['scripts/run-control-battery.mjs', '--control', 'CTRL-012'], { encoding: 'utf8', timeout: 30_000 });
  assert.equal(one.error, undefined, one.error?.message);
  assert.equal(one.status, 0, `${one.stdout}\n${one.stderr}`);
  const report = JSON.parse(one.stdout) as { overall: string; controls: Array<{ id: string; state: string; ingestion: { originalPreserved: boolean }; detection: { state: string } }> };
  assert.equal(report.overall, 'controls-passed');
  assert.deepEqual(report.controls.map(control => [control.id, control.state, control.ingestion.originalPreserved, control.detection.state]), [['CTRL-012', 'passed', true, 'passed']]);

  const combined = spawnSync(process.execPath, ['scripts/run-control-battery.mjs', '--control', 'CTRL-014'], { encoding: 'utf8', timeout: 30_000 });
  assert.equal(combined.error, undefined, combined.error?.message);
  assert.equal(combined.status, 0, `${combined.stdout}\n${combined.stderr}`);
  const all = JSON.parse(combined.stdout) as { counts: { controlsPassed: number; controlsFailed: number; controlsPartial: number; expectedDetectionsChecked: number }; controls: Array<{ state: string; detection: { state: string; checks: Array<{ inspector: string; state: string }> }; inspectors: Array<{ inspector: string; state: string }> }> };
  assert.deepEqual(all.counts, { controls: 1, controlsPassed: 1, controlsFailed: 0, controlsPartial: 0, operationalFailures: 0, expectedDetectionsChecked: 4, expectedDetectionsMissing: 0, detectionChecksRun: 2, expectationsNotRun: 0, unexpectedFindings: 0 });
  assert.deepEqual(all.controls[0]?.detection.checks.map(check => [check.inspector, check.state]), [['text', 'passed'], ['covil-ast', 'passed']]);
  assert.deepEqual(all.controls[0]?.inspectors.map(inspector => [inspector.inspector, inspector.state]), [['covil-ast', 'partial'], ['text', 'partial']]);

  for (const inspector of ['covil-ast', 'text']) {
    const individual = spawnSync(process.execPath, ['scripts/run-control-battery.mjs', '--control', 'CTRL-014', '--inspector', inspector], { encoding: 'utf8', timeout: 30_000 });
    assert.equal(individual.error, undefined, individual.error?.message);
    assert.equal(individual.status, 0, `${individual.stdout}\n${individual.stderr}`);
    const result = JSON.parse(individual.stdout) as { counts: { controlsPartial: number; expectationsNotRun: number }; controls: Array<{ state: string; inspectors: Array<{ inspector: string; state: string }> }> };
    assert.equal(result.controls[0]?.state, 'partial');
    assert.equal(result.counts.controlsPartial, 1);
    assert.equal(result.counts.expectationsNotRun, 1);
    assert.deepEqual(result.controls[0]?.inspectors.map(item => [item.inspector, item.state]), [[inspector, 'partial']]);
  }
});

test('control report separates scanner failures from missed detections and reports one failed control once', () => {
  const failed = spawnSync(process.execPath, ['scripts/run-control-battery.mjs', '--control', 'CTRL-011', '--inspector', 'semgrep'], { encoding: 'utf8', timeout: 30_000, env: { ...process.env, COVIL_CONTROL_REAL: '1' } });
  assert.equal(failed.error, undefined, failed.error?.message);
  assert.equal(failed.status, 1);
  const report = JSON.parse(failed.stdout) as { counts: Record<string, number>; controls: Array<{ state: string; detection: { state: string; checks: Array<{ state: string; reason?: string }> } }> };
  assert.deepEqual(report.counts, { controls: 1, controlsPassed: 0, controlsFailed: 1, controlsPartial: 0, operationalFailures: 1, expectedDetectionsChecked: 0, expectedDetectionsMissing: 0, detectionChecksRun: 0, expectationsNotRun: 1, unexpectedFindings: 0 });
  assert.equal(report.controls[0]?.detection.state, 'not_run');
  assert.equal(report.controls[0]?.detection.checks[0]?.reason, 'operational_failure');
});

test('CTRL-009 default public report excludes the synthetic token and contiguous fragments', async () => {
  const control = await readZip(await readFile('test/controls/vlgs/CTRL-009.vlg'));
  const secret = control.get('assets/synthetic-credential.txt')!.toString().trim();
  const run = spawnSync(process.execPath, ['scripts/run-control-battery.mjs', '--control', 'CTRL-009'], { encoding: 'utf8', timeout: 30_000 });
  assert.equal(run.error, undefined, run.error?.message);
  assert.equal(run.status, 0, `${run.stdout}\n${run.stderr}`);
  for (let index = 0; index <= secret.length - 8; index++) assert.equal(run.stdout.includes(secret.slice(index, index + 8)), false);
});

test('control runner rejects real-scanner execution without explicit opt-in', () => {

  const noOptIn = spawnSync(process.execPath, ['scripts/run-control-battery.mjs', '--inspector', 'semgrep'], { encoding: 'utf8', timeout: 30_000 });
  assert.equal(noOptIn.error, undefined, noOptIn.error?.message);
  assert.equal(noOptIn.status, 1);
  assert.match(noOptIn.stderr, /real_scans_require_opt_in/);
});
