import { strict as assert } from 'node:assert';
import { createPublicKey } from 'node:crypto';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { ingest } from '../src/ingest.js';
import { analyzeReadyObject } from '../src/deterministic/local-round.js';

const realScan = process.env.COVIL_RUN_REAL_SCANS === '1';

test('opt-in real-tool HOM-002 to HOM-003 fixture round', { skip: !realScan }, async () => {
  const required = ['COVIL_CLAMAV_DB', 'COVIL_CLAMAV_CERTS', 'COVIL_YARA_RULES', 'COVIL_YARA_RULES_LICENSE', 'COVIL_OSV_DB', 'COVIL_RETIRE_DB', 'COVIL_SEMGREP_RULES', 'COVIL_SEMGREP_RULES_LICENSE'];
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
    });
    assert.deepEqual(round.results.map(result => result.inspector), ['clamav', 'yara', 'osv-scanner', 'gitleaks', 'retirejs', 'semgrep', 'covil-ast', 'text']);
    assert.ok(round.results.slice(0, 6).every(result => result.status !== 'failed'), 'every configured real external inspector must complete operationally');
    assert.ok(round.results.slice(0, 6).every(result => result.status === 'partial'), 'external scans remain partial until complete per-file coverage is reported');
    for (const result of round.results) for (const reference of result.evidence) assert.equal(round.evidenceStore.get(reference).length, reference.bytes);
    assert.deepEqual(await readFile(join(directory, ingestion.receipt.quarantineId)), bytes, 'original quarantined VLG is unchanged');
    process.stdout.write(`REAL_SCAN_ROUND ${JSON.stringify({ results: round.results.map(result => ({ inspector: result.inspector, version: result.version, status: result.status, findings: result.findings.length, evidence: result.evidence.map(item => item.sha256) })), budget: round.budget, maxRssKiB: process.resourceUsage().maxRSS })}\n`);
  } finally { await rm(directory, { recursive: true, force: true }); }
});
