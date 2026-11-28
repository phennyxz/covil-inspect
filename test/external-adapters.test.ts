import test from 'node:test';
import assert from 'node:assert/strict';
import { parseGitleaksOutput, parseOsvOutput, parseRetireOutput, parseSemgrepOutput, sanitizeGitleaksJson } from '../src/deterministic/external-adapters.js';
import { InspectionBudget } from '../src/deterministic/budget.js';
import { runScan } from '../src/deterministic/executor.js';
import { isNamespaceSetupFailure } from '../src/deterministic/sandbox-failure.js';

const paths = new Set(['deps/package-lock.json', 'assets/cow (1).js']);
const json = (value: unknown) => Buffer.from(JSON.stringify(value));

test('OSV normalizes only IDs and rejects paths outside validated materialization', () => {
  const output = json({ results: [{ source: { path: '/input/deps/package-lock.json' }, packages: [{ vulnerabilities: [{ id: 'GHSA-1234-5678-9abc', summary: 'private text is not copied' }] }] }] });
  const parsed = parseOsvOutput(output, paths);
  assert.equal(parsed.valid, true);
  assert.deepEqual(parsed.findings[0], { kind: 'known-vulnerability', value: 'GHSA-1234-5678-9abc', location: { path: 'deps/package-lock.json' } });
  assert.equal(parseOsvOutput(json({ results: [{ source: { path: '/input/../../etc/passwd' }, packages: [] }] }), paths).valid, false);
  assert.equal(parseOsvOutput(Buffer.from('{'), paths).valid, false);
});

test('Gitleaks normalization never retains the secret or match fields', () => {
  const parsed = parseGitleaksOutput(json([{ RuleID: 'generic-api-key', File: '/input/assets/cow (1).js', StartLine: 7, Secret: 'TEST_ONLY_secret_123', Match: 'token=TEST_ONLY_secret_123' }]), paths);
  assert.equal(parsed.valid, true);
  assert.equal(parsed.findings[0]?.location.path, 'assets/cow (1).js');
  assert.equal(JSON.stringify(parsed.findings).includes('TEST_ONLY_secret_123'), false);
  const sensitiveBytes = json([{ RuleID: 'generic-api-key', File: '/input/assets/cow (1).js', Secret: 'TEST_ONLY_secret_123', Match: 'token=TEST_ONLY_secret_123', Fingerprint: 'TEST_ONLY_secret_123' }]);
  const sanitized = sanitizeGitleaksJson(sensitiveBytes);
  assert.ok(sanitized);
  assert.equal(sanitized.toString('utf8').includes('TEST_ONLY_secret_123'), false);
  assert.equal(parseGitleaksOutput(Buffer.from('{"Secret":'), paths).valid, false);
  assert.equal(parseGitleaksOutput(json([{ RuleID: 'x', File: '/input/../../etc/passwd', Secret: 'not persisted' }]), paths).valid, false);
  assert.equal(parseGitleaksOutput(json({ error: 'invalid' }), paths).valid, false);
});

test('Retire.js parser accepts local JSON findings and rejects unknown paths', () => {
  const parsed = parseRetireOutput(json({ data: [{ file: '/input/assets/cow (1).js', results: [{ severity: 'high', identifiers: { CVE: ['CVE-2026-1234'] } }] }], errors: [] }), paths);
  assert.equal(parsed.valid, true);
  assert.equal(parsed.findings[0]?.value, 'CVE-2026-1234');
  assert.equal(parseRetireOutput(json([{ file: '/input/not-submitted.js', results: [{ summary: 'x' }] }]), paths).valid, false);
  assert.equal(parseRetireOutput(Buffer.from('[] trailing'), paths).valid, false);
});

test('Semgrep parser preserves positions while confining findings to the input set', () => {
  const parsed = parseSemgrepOutput(json({ results: [{ check_id: 'covil.rule', path: 'assets/cow (1).js', start: { line: 3, col: 2 } }], errors: [] }), paths);
  assert.equal(parsed.valid, true);
  assert.deepEqual(parsed.findings[0]?.location, { path: 'assets/cow (1).js', line: 3, column: 2 });
  assert.equal(parseSemgrepOutput(json({ results: [{ check_id: 'x', path: '../escape.js', start: { line: 1 } }], errors: [] }), paths).valid, false);
  assert.equal(parseSemgrepOutput(json({ results: [], errors: [{ message: 'could not load rules' }] }), paths).valid, false);
});

test('aggregate budget bounds process count, configuration reads and cancellation before spawn', async () => {
  const budget = new InspectionBudget({ wallMs: 60_000, configReadBytes: 8, processes: 1, configEntries: 1 });
  budget.chargeConfigBytes(8);
  assert.throws(() => budget.chargeConfigBytes(1), /inspection_config_read_budget/);
  budget.claimMetadataEntry();
  assert.throws(() => budget.claimMetadataEntry(), /inspection_config_metadata_budget/);
  budget.claimProcess();
  assert.throws(() => budget.claimProcess(), /inspection_process_budget/);
  const cancelled = new AbortController(); cancelled.abort();
  const output = await runScan({ kind: 'gitleaks', inputDirectory: '/tmp' }, cancelled.signal);
  assert.equal(output.failure, 'cancelled');
});

test('Bubblewrap namespace denials are classified without exposing native stderr', () => {
  assert.equal(isNamespaceSetupFailure(Buffer.from('bwrap: No permissions to create new namespace')), true);
  assert.equal(isNamespaceSetupFailure(Buffer.from('operation not permitted while setting up namespace')), true);
  assert.equal(isNamespaceSetupFailure(Buffer.from('scanner found no issues')), false);
});

test('aggregate byte and entry budgets enforce the approved HOM-002 limits', () => {
  const budget = new InspectionBudget();
  budget.chargeInputBytes(64 * 1024 * 1024);
  assert.throws(() => budget.chargeInputBytes(1), /inspection_input_budget/);
  budget.chargeExpandedBytes(256 * 1024 * 1024, 4096);
  assert.throws(() => budget.chargeExpandedBytes(1, 0), /inspection_expanded_budget/);
  budget.chargeMaterializedBytes(256 * 1024 * 1024);
  assert.throws(() => budget.chargeMaterializedBytes(1), /inspection_materialization_budget/);
});
