import { strict as assert } from 'node:assert';
import { test } from 'node:test';
import { createPublicKey } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { analyzeCapabilities, analyzeText } from '../src/deterministic/local-analysis.js';
import { analyzeReadyObject } from '../src/deterministic/local-round.js';
import { ingest } from '../src/ingest.js';
import { readQuarantine } from '../src/receive.js';
import { isInspectorResult } from '../src/deterministic/contracts.js';

test('literal capability references are located and compared without executing code', () => {
  const code = Buffer.from('throw new Error("must not execute");\ncovil.has("storage.save"); covil.request("network.multiplayer"); covil.has(variable);');
  const result = analyzeCapabilities(new Map([['game.js', code]]), new Set(['storage.save']));
  assert.equal(result.status, 'partial');
  assert.deepEqual(result.findings.map(f => [f.value, f.declared]).sort(), [['network.multiplayer', false], ['storage.save', true]]);
  assert.equal(result.findings.find(f => f.value === 'storage.save')?.location.line, 2);
  assert.ok(result.limitations.includes('dynamic_or_invalid_capability_reference'));
});

test('text indicators retain location and frequency without a rating or raw context', () => {
  const result = analyzeText(new Map([['story.txt', Buffer.from('horror\nhorror e drogas')]]));
  assert.equal(result.findings.filter(f => f.value === 'horror').length, 2);
  assert.ok(result.findings.some(f => f.value === 'drugs' && f.location.line === 2));
  assert.ok(result.limitations.includes('text_indicators_require_context_and_do_not_determine_rating'));
});

test('HTML inline scripts and static bracket access retain original location', () => {
  const html = '<html>\n<script>\ncovil["has"]("storage.save");\n</script>\n<script type="application/json">{"text":"covil.has(\\"fake.id\\")"}</script></html>';
  const result = analyzeCapabilities(new Map([['index.html', Buffer.from(html)]]), new Set(['storage.save']));
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0]?.value, 'storage.save');
  assert.equal(result.findings[0]?.location.line, 3);
});

test('oversized and invalid text reduce coverage rather than imply absence of indicators', () => {
  const result = analyzeText(new Map([['large.txt', Buffer.alloc(1024 * 1024 + 1)], ['invalid.txt', Buffer.from([255])]]));
  assert.equal(result.status, 'partial');
  assert.equal(result.coverage.skipped, 2);
  assert.deepEqual(result.findings, []);
});

test('preliminary analysis accepts only ready input and detects quarantine tampering', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'inspect-local-'));
  const bytes = await readFile('test/fixtures/game-spec-signed.vlg');
  const publicKey = createPublicKey({ key: Buffer.from('302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a', 'hex'), format: 'der', type: 'spki' });
  try {
    const result = await ingest([bytes], dir, { lookup: async () => ({ status: 'found', state: 'active', subjectId: 'subject:test', publicKey }) });
    assert.equal(result.status, 'ready');
    if (result.status !== 'ready') return;
    const round = await analyzeReadyObject(result, dir);
    assert.equal(round.status, 'partial');
    assert.equal(round.objectSha256, result.receipt.sha256);
    assert.ok(round.results.every(isInspectorResult));
    assert.deepEqual(round.results.map(item => item.inspector), ['clamav', 'yara', 'osv-scanner', 'gitleaks', 'retirejs', 'semgrep', 'covil-ast', 'text']);
    const toolsWithoutConfiguredLocalData = round.results.filter(item => ['osv-scanner', 'retirejs', 'semgrep'].includes(item.inspector));
    assert.ok(toolsWithoutConfiguredLocalData.every(item => item.status === 'failed' && item.coverage.basis === 'unknown'), JSON.stringify(toolsWithoutConfiguredLocalData.map(({ inspector, status, coverage, limitations, exitCode }) => ({ inspector, status, coverage, limitations, exitCode }))));
    const gitleaks = round.results.find(item => item.inspector === 'gitleaks');
    assert.ok(gitleaks?.status === 'failed' || gitleaks?.status === 'partial', 'Gitleaks has embedded rules and may run without external data, but cannot claim complete coverage');
    const cancelled = new AbortController(); cancelled.abort();
    const incomplete = await analyzeReadyObject(result, dir, cancelled.signal);
    assert.equal(incomplete.status, 'partial');
    assert.equal(incomplete.results.find(item => item.inspector === 'clamav')?.status, 'failed');
    assert.deepEqual(await readQuarantine(dir, result.receipt), bytes);
    await writeFile(join(dir, result.receipt.quarantineId), Buffer.alloc(bytes.length));
    await assert.rejects(analyzeReadyObject(result, dir));
    const refused = await ingest([Buffer.alloc(2)], dir, { lookup: async () => ({ status: 'unknown' }) }, { maxInput: 1, zip: { maxFiles: 1, maxUncompressed: 1, maxRatio: 1 } });
    await assert.rejects(analyzeReadyObject(refused, dir), /readiness/);
  } finally { await rm(dir, { recursive: true, force: true }); }
});
