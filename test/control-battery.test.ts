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
interface Control { id: string; file: string; sha256: string; bytes: number; title: string; ingestion: { status: string; reason: string }; expected: { mode: string; inspector?: string; category?: string; values?: string[]; value?: string; path?: string; line?: number; declared?: boolean; ca?: string } }

test('control VLG generation is reproducible and manifest hashes match committed packages', async () => {
  const generated = spawnSync(process.execPath, ['scripts/generate-control-vlgs.mjs', '--check'], { encoding: 'utf8' });
  assert.equal(generated.status, 0, `${generated.stdout}\n${generated.stderr}`);
  const manifest = JSON.parse(await readFile('test/controls/manifest.json', 'utf8')) as { schemaVersion: string; testIdentity: { keyId: string }; controls: Control[] };
  assert.equal(manifest.schemaVersion, 'covil-inspect-control-vlgs-v1');
  assert.equal(manifest.controls.length, 14);
  assert.equal(new Set(manifest.controls.map(control => control.id)).size, 14);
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
        if (control.expected.inspector === 'covil-ast') {
          const gameManifest = JSON.parse(files.get('manifest.json')!.toString('utf8')) as { capabilities: { required: string[]; optional: string[] } };
          const declared = new Set([...gameManifest.capabilities.required, ...gameManifest.capabilities.optional]);
          const findings = analyzeCapabilities(files, declared).findings;
          assert.ok(findings.some(item => item.value === control.expected.value && item.location.path === control.expected.path && item.location.line === control.expected.line && item.declared === control.expected.declared), control.id);
        } else {
          const findings = analyzeText(files).findings;
          const values = control.expected.values ?? [control.expected.value!];
          for (const value of values) assert.ok(findings.some(item => item.kind === control.expected.category && item.value === value && item.location.path === control.expected.path), `${control.id}:${value}`);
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
  const syntheticToken = ['ghp_', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', '0123456789'].join('');
  assert.ok(gitleaks.get('assets/synthetic-credential.txt')!.toString().includes(syntheticToken));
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
  assert.match(generatedSource, /TEST ONLY, NOT A CREDENTIAL/);
  assert.match(generatedSource, /X5O!P%@AP/);
  assert.doesNotMatch(generatedSource, /fetch\(|spawn\(|exec\(/);
});

test('control runner supports one deterministic control and rejects real-scanner execution without explicit opt-in', () => {
  const one = spawnSync(process.execPath, ['scripts/run-control-battery.mjs', '--control', 'CTRL-012'], { encoding: 'utf8', timeout: 30_000 });
  assert.equal(one.status, 0, `${one.stdout}\n${one.stderr}`);
  const report = JSON.parse(one.stdout) as { overall: string; controls: Array<{ id: string; ingestion: { originalPreserved: boolean }; detection: { state: string } }> };
  assert.equal(report.overall, 'controls-passed');
  assert.deepEqual(report.controls.map(control => [control.id, control.ingestion.originalPreserved, control.detection.state]), [['CTRL-012', true, 'passed']]);

  const noOptIn = spawnSync(process.execPath, ['scripts/run-control-battery.mjs', '--inspector', 'semgrep'], { encoding: 'utf8', timeout: 30_000 });
  assert.equal(noOptIn.status, 1);
  assert.match(noOptIn.stderr, /real_scans_require_opt_in/);
});
