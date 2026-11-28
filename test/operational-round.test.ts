import { strict as assert } from 'node:assert';
import { createPublicKey } from 'node:crypto';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import type { InspectorId, InspectorResult } from '../src/deterministic/contracts.js';
import { ingest } from '../src/ingest.js';
import { analyzeReadyObject } from '../src/deterministic/local-round.js';

const realScan = process.env.COVIL_RUN_REAL_SCANS === '1';
const inspectorIds: InspectorId[] = ['clamav', 'yara', 'osv-scanner', 'gitleaks', 'retirejs', 'semgrep', 'covil-ast', 'text'];

function diagnosticCode(value: string): string {
  return value.replace(/[^A-Za-z0-9_.:-]/g, '_').slice(0, 128) || 'unspecified';
}

function diagnostic(result: InspectorResult) {
  return {
    inspector: result.inspector,
    version: diagnosticCode(result.version),
    state: result.status,
    durationMs: Math.round(result.durationMs),
    ...(result.exitCode === undefined ? {} : { exitCode: result.exitCode }),
    failureReason: result.status === 'failed' ? diagnosticCode(result.limitations[0] ?? 'inspector_failed') : null,
    filesExamined: result.coverage.examined,
    filesSkipped: result.coverage.skipped,
    findings: result.findings.length,
    coverage: result.coverage,
    limitations: result.limitations.map(diagnosticCode),
    evidence: result.evidence.map(({ sha256, bytes, mediaType, private: isPrivate }) => ({ sha256, bytes, mediaType, private: isPrivate })),
  };
}

test('operational inspector diagnostic reports safe fields without findings or native output', () => {
  const safeResult: InspectorResult = {
    inspector: 'gitleaks', version: '8.30.1', status: 'failed', inputSha256: 'a'.repeat(64),
    configurationSha256: 'b'.repeat(64), rulesSha256: 'c'.repeat(64), observedAt: '2026-01-01T00:00:00.000Z',
    durationMs: 12.7, exitCode: 2,
    findings: [{ kind: 'secret-indicator', value: 'TEST_ONLY_secret_value', location: { path: 'asset.js' } }],
    coverage: { examined: 3, skipped: 1, basis: 'tool-reported' }, limitations: ['sandbox_unavailable'],
    evidence: [{ sha256: 'd'.repeat(64), bytes: 84, mediaType: 'application/json', private: true }],
  };
  const summary = diagnostic(safeResult);
  assert.equal(summary.inspector, 'gitleaks');
  assert.equal(summary.exitCode, 2);
  assert.equal(summary.filesExamined, 3);
  assert.equal(summary.findings, 1);
  assert.equal(summary.failureReason, 'sandbox_unavailable');
  assert.equal(JSON.stringify(summary).includes('TEST_ONLY_secret_value'), false);
  assert.deepEqual(summary.evidence, [{ sha256: 'd'.repeat(64), bytes: 84, mediaType: 'application/json', private: true }]);
});

test('opt-in real-tool HOM-002 to HOM-003 fixture round', { skip: !realScan }, async () => {
  const selected = process.env.COVIL_RUN_REAL_INSPECTOR as InspectorId | undefined;
  if (selected && !inspectorIds.includes(selected)) throw new Error(`unknown inspector: ${diagnosticCode(selected)}`);
  const allRequired: Record<string, string[]> = {
    clamav: ['COVIL_CLAMAV_DB', 'COVIL_CLAMAV_CERTS'],
    yara: ['COVIL_YARA_RULES', 'COVIL_YARA_RULES_LICENSE'],
    'osv-scanner': ['COVIL_OSV_DB'],
    gitleaks: [],
    retirejs: ['COVIL_RETIRE_DB'],
    semgrep: ['COVIL_SEMGREP_RULES', 'COVIL_SEMGREP_RULES_LICENSE'],
    'covil-ast': [], text: [],
  };
  const required = selected ? (allRequired[selected] ?? []) : Object.values(allRequired).flat();
  for (const name of required) assert.ok(process.env[name], `${name} is required when COVIL_RUN_REAL_SCANS=1`);
  const directory = await mkdtemp(join(tmpdir(), 'covil-real-round-'));
  const bytes = await readFile('test/fixtures/game-spec-signed.vlg');
  const publicKey = createPublicKey({ key: Buffer.from('302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a', 'hex'), format: 'der', type: 'spki' });
  try {
    const ingestion = await ingest([bytes], directory, { lookup: async () => ({ status: 'found', state: 'active', subjectId: 'subject:test', publicKey }) });
    assert.equal(ingestion.status, 'ready');
    if (ingestion.status !== 'ready') return;
    const round = await analyzeReadyObject(ingestion, directory, undefined, {
      yaraRules: { path: process.env.COVIL_YARA_RULES!, license: process.env.COVIL_YARA_RULES_LICENSE! },
      externalTools: {
        clamav: { databaseDirectory: process.env.COVIL_CLAMAV_DB!, certificateDirectory: process.env.COVIL_CLAMAV_CERTS! },
        osv: { databaseDirectory: process.env.COVIL_OSV_DB! },
        gitleaks: true,
        retirejs: { databaseDirectory: process.env.COVIL_RETIRE_DB! },
        semgrep: { rulesFile: process.env.COVIL_SEMGREP_RULES!, license: process.env.COVIL_SEMGREP_RULES_LICENSE! },
      },
      ...(selected ? { onlyInspector: selected } : {}),
    });
    process.stdout.write(`HOM003_INSPECTOR_DIAGNOSTICS ${JSON.stringify({ mode: selected ?? 'integrated', results: round.results.map(diagnostic) })}\n`);
    if (selected) {
      assert.deepEqual(round.results.map(result => result.inspector), [selected]);
      assert.notEqual(round.results[0]?.status, 'failed', `selected inspector ${selected} failed; see HOM003_INSPECTOR_DIAGNOSTICS above`);
    } else {
      assert.deepEqual(round.results.map(result => result.inspector), inspectorIds);
      assert.ok(round.results.slice(0, 6).every(result => result.status !== 'failed'), 'every configured real external inspector must complete operationally; see HOM003_INSPECTOR_DIAGNOSTICS above');
      assert.ok(round.results.slice(0, 6).every(result => result.status === 'partial'), 'external scans remain partial until complete per-file coverage is reported; see HOM003_INSPECTOR_DIAGNOSTICS above');
    }
    for (const result of round.results) for (const reference of result.evidence) assert.equal(round.evidenceStore.get(reference).length, reference.bytes);
    assert.deepEqual(await readFile(join(directory, ingestion.receipt.quarantineId)), bytes, 'original quarantined VLG is unchanged');
    process.stdout.write(`REAL_SCAN_ROUND ${JSON.stringify({ results: round.results.map(result => ({ inspector: result.inspector, version: result.version, status: result.status, findings: result.findings.length, evidence: result.evidence.map(item => item.sha256) })), budget: round.budget, maxRssKiB: process.resourceUsage().maxRSS })}\n`);
  } finally { await rm(directory, { recursive: true, force: true }); }
});
