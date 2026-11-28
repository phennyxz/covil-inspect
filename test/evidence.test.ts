import { strict as assert } from 'node:assert';
import { test } from 'node:test';
import { INSPECTORS, isInspectorResult, type InspectorResult } from '../src/deterministic/contracts.js';
import { EvidenceCache, type CacheIdentity } from '../src/deterministic/evidence-cache.js';
import { EvidenceStore } from '../src/deterministic/evidence-store.js';

const hash = 'a'.repeat(64), config = 'b'.repeat(64), rules = 'c'.repeat(64);
const identity: CacheIdentity = { owner: 'one', objectSha256: hash, inspector: 'text', version: '1', configurationSha256: config, rulesSha256: rules };
const result: InspectorResult = { inspector: 'text', version: '1', status: 'completed', inputSha256: hash, configurationSha256: config, rulesSha256: rules, observedAt: '2026-01-01T00:00:00.000Z', durationMs: 3, findings: [], coverage: { examined: 1, skipped: 0, basis: 'tool-reported' }, limitations: [], evidence: [] };
const now = Date.parse('2026-01-01T01:00:00.000Z');

test('registry fixes the required inspection order without VirusTotal', () => {
  assert.deepEqual(INSPECTORS.map(item => item.id), ['clamav', 'yara', 'osv-scanner', 'gitleaks', 'retirejs', 'semgrep', 'covil-ast', 'text']);
  assert.ok(INSPECTORS.every(item => item.required && !item.requiresNetwork));
});

test('formal result schema rejects missing fields, invalid timestamps and non-private evidence', () => {
  assert.equal(isInspectorResult(result), true);
  assert.equal(isInspectorResult({ ...result, exitCode: 1 }), true);
  assert.equal(isInspectorResult({ ...result, exitCode: '1' }), false);
  assert.equal(isInspectorResult({ ...result, observedAt: '2026-02-30T00:00:00.000Z' }), false);
  assert.equal(isInspectorResult({ ...result, inputSha256: 'bad' }), false);
  assert.equal(isInspectorResult({ ...result, evidence: [{ sha256: hash, bytes: 1, mediaType: 'text/plain', private: false }] }), false);
  assert.equal(isInspectorResult({ ...result, unexpected: true }), false);
});

test('private evidence is copied, bounded, hashed and separated per inspection', () => {
  const store = new EvidenceStore(5), other = new EvidenceStore(5), raw = Buffer.from('test');
  const ref = store.put(raw, 'text/plain'); raw.fill(0);
  assert.equal(store.get(ref).toString(), 'test');
  const copy = store.get(ref); copy.fill(0);
  assert.equal(store.get(ref).toString(), 'test');
  assert.throws(() => other.get(ref));
  assert.throws(() => store.get({ ...ref, bytes: 3 }));
  assert.throws(() => store.put(Buffer.from('xx'), 'text/plain'), /limit/);
  store.clear(); assert.throws(() => store.get(ref));
});

test('cache respects owner, input, versions, rules, configuration, status and expiry', () => {
  const cache = new EvidenceCache();
  cache.put(identity, result, now + 1000, now);
  assert.deepEqual(cache.get(identity, now), result);
  for (const changed of [{ owner: 'two' }, { objectSha256: 'd'.repeat(64) }, { version: '2' }, { configurationSha256: 'd'.repeat(64) }, { rulesSha256: 'd'.repeat(64) }]) assert.equal(cache.get({ ...identity, ...changed }, now), undefined);
  const copy = cache.get(identity, now)!; copy.limitations.push('changed');
  assert.deepEqual(cache.get(identity, now)?.limitations, []);
  assert.throws(() => cache.put(identity, { ...result, status: 'partial' }, now + 1000, now));
  assert.equal(cache.get(identity, now + 1000), undefined);
});
