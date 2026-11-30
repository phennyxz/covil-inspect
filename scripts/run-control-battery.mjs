import assert from 'node:assert/strict';
import { createHash, createPublicKey } from 'node:crypto';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { performance } from 'node:perf_hooks';
import { ingest } from '../dist/src/ingest.js';
import { readQuarantine } from '../dist/src/receive.js';
import { readZip } from '../dist/src/zip.js';
import { analyzeCapabilities, analyzeText } from '../dist/src/deterministic/local-analysis.js';
import { AST_RULES_SHA256, LOCAL_CONFIG_SHA256, TEXT_DICTIONARY_VERSION, TEXT_RULES_SHA256 } from '../dist/src/deterministic/local-analysis.js';
import { analyzeReadyObject } from '../dist/src/deterministic/local-round.js';
import { CONTROL_TEST_PUBLIC_KEY_DER } from './control-vlgs.mjs';
import { CONTROL_009_TOKEN } from './control-vlgs.mjs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const externalIds = ['clamav', 'yara', 'osv-scanner', 'gitleaks', 'retirejs', 'semgrep'];
const allIds = [...externalIds, 'covil-ast', 'text'];
function parseArgs(argv) {
  let control, inspector;
  for (let index = 0; index < argv.length; index++) {
    const arg = argv[index];
    if (arg === '--control' && argv[index + 1]) control = argv[++index];
    else if (arg === '--inspector' && argv[index + 1]) inspector = argv[++index];
    else throw new Error('usage');
  }
  if (inspector && !allIds.includes(inspector)) throw new Error('inspector_not_allowed');
  if (control && !/^CTRL-(?:00[1-9]|01[0-4])$/.test(control)) throw new Error('control_not_allowed');
  return { control, inspector };
}
function safeFinding(finding) {
  return { category: finding.kind, value: String(finding.value).slice(0, 160), path: finding.location.path, ...(finding.location.line === undefined ? {} : { line: finding.location.line }), ...(finding.declared === undefined ? {} : { declared: finding.declared }) };
}
function expectedMatch(finding, expected) {
  return finding.category === expected.category && finding.path === expected.path &&
    (expected.value === undefined || expected.value === 'advisory-id' || finding.value === expected.value) &&
    (expected.line === undefined || finding.line === expected.line) &&
    (expected.declared === undefined || finding.declared === expected.declared);
}
function tokenFragments(token) { return Array.from({ length: Math.max(0, token.length - 7) }, (_, index) => token.slice(index, index + 8)); }
function assertControlSecretAbsent(serialized, evidenceStore) {
  const fragments = tokenFragments(CONTROL_009_TOKEN);
  for (const fragment of fragments) {
    if (serialized.includes(fragment)) throw new Error('synthetic_secret_leak');
    for (const reference of evidenceStore ?? []) {
      const bytes = reference.bytes;
      if (bytes.includes(Buffer.from(fragment))) throw new Error('synthetic_secret_leak_in_results');
    }
  }
}
function verifyEvidence(round) {
  let references = 0;
  for (const result of round.results) {
    assert.equal(result.inputSha256, round.objectSha256, `${result.inspector}: evidence association input hash`);
    for (const reference of result.evidence) {
      assert.equal(reference.private, true);
      const bytes = round.evidenceStore.get(reference);
      assert.equal(bytes.length, reference.bytes);
      assert.equal(createHash('sha256').update(bytes).digest('hex'), reference.sha256);
      references++;
    }
  }
  return references;
}
function scannerConfig() {
  const { env } = process;
  return {
    externalTools: {
      clamav: { databaseDirectory: env.COVIL_CLAMAV_DB ?? '', certificateDirectory: env.COVIL_CLAMAV_CERTS ?? '' },
      osv: { databaseDirectory: env.COVIL_OSV_DB ?? '' },
      gitleaks: true,
      retirejs: { databaseDirectory: env.COVIL_RETIRE_DB ?? '' },
      semgrep: { rulesFile: env.COVIL_SEMGREP_RULES ?? '', license: env.COVIL_SEMGREP_RULES_LICENSE ?? '' },
    },
  };
}

async function main() {
  const selection = parseArgs(process.argv.slice(2));
  if (selection.inspector && externalIds.includes(selection.inspector) && process.env.COVIL_CONTROL_REAL !== '1') throw new Error('real_scans_require_opt_in');
  const manifest = JSON.parse(await readFile(join(root, 'test/controls/manifest.json'), 'utf8'));
  if (manifest.schemaVersion !== 'covil-inspect-control-vlgs-v1') throw new Error('manifest_schema');
  const publicKey = createPublicKey({ key: CONTROL_TEST_PUBLIC_KEY_DER, format: 'der', type: 'spki' });
  const controls = selection.control ? manifest.controls.filter(item => item.id === selection.control) : manifest.controls;
  if (!controls.length) throw new Error('control_missing');
  const selectedResults = [];
  const overallStart = performance.now(), usageStart = process.resourceUsage();
  let operationFailures = 0, expectedDetectionsMissing = 0, unexpectedFindings = 0, expectedDetectionsChecked = 0, detectionChecksRun = 0, expectationsNotRun = 0;
  let controlsPassed = 0, controlsFailed = 0, controlsPartial = 0;

  for (const spec of controls) {
    const started = performance.now(), usageBefore = process.resourceUsage();
    const bytes = await readFile(join(root, 'test/controls', spec.file));
    assert.equal(bytes.length, spec.bytes, `${spec.id}: package length`);
    const inputSha256 = createHash('sha256').update(bytes).digest('hex');
    assert.equal(inputSha256, spec.sha256, `${spec.id}: package SHA-256`);
    const quarantine = await mkdtemp(join(tmpdir(), `covil-${spec.id.toLowerCase()}-`));
    let ingestion;
    try {
      const state = spec.expected.ca === 'revoked' ? 'revoked' : 'active';
      ingestion = await ingest([bytes], quarantine, { lookup: async keyId => keyId === manifest.testIdentity.keyId ? { status: 'found', state, subjectId: manifest.testIdentity.subjectId, publicKey } : { status: 'unknown' } });
      assert.equal(ingestion.status, spec.ingestion.status, `${spec.id}: ingestion status`);
      if ('reason' in ingestion) assert.equal(ingestion.reason, spec.ingestion.reason, `${spec.id}: ingestion reason`);
      const preserved = ingestion.status === 'refused' ? undefined : await readQuarantine(quarantine, ingestion.receipt);
      assert.ok(preserved?.equals(bytes), `${spec.id}: original VLG bytes were preserved in quarantine`);

      let files;
      let localResults = [];
      let localSummaries = [];
      if (ingestion.status === 'ready') {
        files = await readZip(bytes);
        const gameManifest = JSON.parse(files.get('manifest.json').toString('utf8'));
        const declared = new Set([...gameManifest.capabilities.required, ...gameManifest.capabilities.optional]);
        const astStart = performance.now();
        const ast = analyzeCapabilities(files, declared);
        const astDuration = performance.now() - astStart;
        const textStart = performance.now();
        const text = analyzeText(files);
        const textDuration = performance.now() - textStart;
        localResults = [
          ...ast.findings.map(safeFinding).map(finding => ({ inspector: 'covil-ast', ...finding })),
          ...text.findings.map(safeFinding).map(finding => ({ inspector: 'text', ...finding })),
        ];
        localSummaries = [
          { inspector: 'covil-ast', version: '1.1.0;typescript=6.0.3;parse5=8.1.1', state: 'partial', durationMs: Math.round(astDuration), findings: ast.findings.length, coverage: { ...ast.coverage, basis: 'submitted-files' }, limitations: ast.limitations, configurationSha256: LOCAL_CONFIG_SHA256, rulesSha256: AST_RULES_SHA256, evidence: [] },
          { inspector: 'text', version: TEXT_DICTIONARY_VERSION, state: 'partial', durationMs: Math.round(textDuration), findings: text.findings.length, coverage: { ...text.coverage, basis: 'submitted-files' }, limitations: text.limitations, configurationSha256: LOCAL_CONFIG_SHA256, rulesSha256: TEXT_RULES_SHA256, evidence: [] },
        ];
      }

      const requestedExternal = [];
      if (process.env.COVIL_CONTROL_REAL === '1' && ingestion.status === 'ready') {
        if (selection.inspector && externalIds.includes(selection.inspector)) requestedExternal.push(selection.inspector);
        else if (!selection.inspector && spec.id === 'CTRL-001') requestedExternal.push(...externalIds);
        else if (!selection.inspector && spec.expected.inspector && externalIds.includes(spec.expected.inspector)) requestedExternal.push(spec.expected.inspector);
      }
      let round;
      if (requestedExternal.length && ingestion.status === 'ready') {
        const config = scannerConfig();
        const yaraRules = spec.id === 'CTRL-007'
          ? { path: join(root, 'test/controls/rules/CTRL-007.yar'), license: 'MIT' }
          : process.env.COVIL_YARA_RULES ? { path: process.env.COVIL_YARA_RULES, license: process.env.COVIL_YARA_RULES_LICENSE ?? '' } : undefined;
        round = await analyzeReadyObject(ingestion, quarantine, undefined, {
          ...(requestedExternal.length === externalIds.length && !selection.inspector ? {} : { onlyInspector: requestedExternal[0] }),
          ...config, ...(yaraRules ? { yaraRules } : {}),
        });
        verifyEvidence(round);
      }

      const returnedInspectors = new Set(round?.results.map(result => result.inspector) ?? []);
      const visibleLocalInspectors = new Set(localSummaries.filter(item => !selection.inspector || selection.inspector === item.inspector).map(item => item.inspector));
      const findings = [
        ...localResults.filter(item => visibleLocalInspectors.has(item.inspector) && !returnedInspectors.has(item.inspector)),
        ...(round?.results ?? []).flatMap(result => result.findings.map(safeFinding).map(finding => ({ inspector: result.inspector, ...finding }))),
      ];
      let expectedState = 'not_applicable', controlDetectionFailed = false;
      const detectionChecks = [];
      const expectation = spec.expected;
      if (expectation.mode === 'no-findings') {
        const baseline = selection.inspector ? [selection.inspector] : expectation.inspectors ?? allIds;
        for (const inspector of baseline) {
          const result = round?.results.find(item => item.inspector === inspector);
          const local = localSummaries.find(item => item.inspector === inspector && visibleLocalInspectors.has(inspector));
          if (!result && !local) { expectationsNotRun++; detectionChecks.push({ inspector, state: 'not_run' }); continue; }
          if (result?.status === 'failed') { expectationsNotRun++; detectionChecks.push({ inspector, state: 'not_run', reason: 'operational_failure' }); continue; }
          detectionChecksRun++;
          const applicable = findings.filter(item => item.inspector === inspector);
          unexpectedFindings += applicable.length;
          if (applicable.length) controlDetectionFailed = true;
          detectionChecks.push({ inspector, state: applicable.length ? 'failed' : 'passed', unexpectedFindings: applicable.length });
        }
        expectedState = detectionChecks.some(item => item.state === 'failed') ? 'failed' : detectionChecks.every(item => item.state === 'passed') ? 'passed' : detectionChecks.some(item => item.state === 'passed') ? 'partial' : 'not_run';
      } else if (expectation.mode === 'finding' || expectation.mode === 'findings') {
        const expectedGroups = new Map();
        for (const group of [expectation, ...(expectation.additionalExpectations ?? [])]) {
          const items = group.mode === 'findings' ? group.values.map(value => ({ ...group, value })) : [group];
          expectedGroups.set(group.inspector, [...(expectedGroups.get(group.inspector) ?? []), ...items]);
        }
        for (const [inspector, expectedItems] of expectedGroups) {
          if (selection.inspector && selection.inspector !== inspector) { expectationsNotRun++; detectionChecks.push({ inspector, state: 'not_run', reason: 'inspector_not_selected' }); continue; }
          const result = round?.results.find(item => item.inspector === inspector);
          const local = localSummaries.find(item => item.inspector === inspector && visibleLocalInspectors.has(inspector));
          if (!result && !local) { expectationsNotRun++; detectionChecks.push({ inspector, state: 'not_run' }); continue; }
          if (result?.status === 'failed') { expectationsNotRun++; detectionChecks.push({ inspector, state: 'not_run', reason: 'operational_failure' }); continue; }
          detectionChecksRun++; expectedDetectionsChecked += expectedItems.length;
          const targetFindings = findings.filter(item => item.inspector === inspector);
          const matchedIndices = new Set();
          const matched = expectedItems.map(item => {
            const index = targetFindings.findIndex((finding, candidate) => !matchedIndices.has(candidate) && expectedMatch(finding, item));
            if (index >= 0) matchedIndices.add(index);
            return index >= 0 ? targetFindings[index] : undefined;
          });
          const missing = matched.filter(item => !item).length;
          const unmatched = targetFindings.filter((_, index) => !matchedIndices.has(index));
          expectedDetectionsMissing += missing;
          unexpectedFindings += unmatched.length;
          if (missing || unmatched.length) controlDetectionFailed = true;
          detectionChecks.push({ inspector, state: missing || unmatched.length ? 'failed' : 'passed', expected: expectedItems.length, missing, unexpectedFindings: unmatched.length, matches: matched.filter(Boolean) });
        }
        expectedState = detectionChecks.some(item => item.state === 'failed') ? 'failed' : detectionChecks.every(item => item.state === 'passed') ? 'passed' : detectionChecks.some(item => item.state === 'passed') ? 'partial' : 'not_run';
      } else if (expectation.mode === 'ingestion-rejection') expectedState = 'validated';

      const failedInspectors = (round?.results ?? []).filter(result => result.status === 'failed');
      operationFailures += failedInspectors.length;
      const scannerSummary = (round?.results ?? []).map(result => ({
        inspector: result.inspector, version: result.version, state: result.status, durationMs: Math.round(result.durationMs),
        ...(result.exitCode === undefined ? {} : { exitCode: result.exitCode }), findings: result.findings.length,
        coverage: result.coverage, limitations: result.limitations, configurationSha256: result.configurationSha256,
        rulesSha256: result.rulesSha256, evidence: result.evidence.map(({ sha256, bytes: size, mediaType, private: isPrivate }) => ({ sha256, bytes: size, mediaType, private: isPrivate })),
      }));
      for (const local of localSummaries) if (visibleLocalInspectors.has(local.inspector) && !scannerSummary.some(item => item.inspector === local.inspector)) scannerSummary.push(local);
      if (expectation.secretMustNotAppear) assertControlSecretAbsent(JSON.stringify({ findings, inspectors: scannerSummary }), (round?.results ?? []).flatMap(result => result.evidence.map(reference => ({ bytes: round.evidenceStore.get(reference) }))));
      const controlFailed = failedInspectors.length > 0 || controlDetectionFailed;
      const controlPartial = !controlFailed && detectionChecks.some(item => item.state === 'not_run');
      if (controlFailed) controlsFailed++; else if (controlPartial) controlsPartial++; else controlsPassed++;
      selectedResults.push({
        id: spec.id, state: controlFailed ? 'failed' : controlPartial ? 'partial' : 'passed', inputSha256, packageBytes: bytes.length, ingestion: { state: ingestion.status, reason: 'reason' in ingestion ? ingestion.reason : null, originalPreserved: true },
        detection: { state: expectedState, expected: expectation, checks: detectionChecks, matches: findings },
        inspectors: scannerSummary, resource: { elapsedMs: Math.round(performance.now() - started), userCpuMicros: process.resourceUsage().userCPUTime - usageBefore.userCPUTime,
          systemCpuMicros: process.resourceUsage().systemCPUTime - usageBefore.systemCPUTime, processMaxRssKiB: process.resourceUsage().maxRSS,
          cpuAndRssScope: 'Node.js runner process; external child CPU/RSS not measured by this runner', ...(round ? { budget: round.budget } : { budget: 'not-run' }) },
      });
    } finally { await rm(quarantine, { recursive: true, force: true }); }
  }
  const report = {
    schemaVersion: 'covil-control-run-v1', mode: process.env.COVIL_CONTROL_REAL === '1' ? 'real-scanner-opt-in' : 'structural-and-local-simulated-ca',
    overall: controlsFailed ? 'failed' : expectationsNotRun ? 'partial; scanner expectations remain untested' : 'controls-passed',
    approvals: 'none; controls provide no package verdict or complete-coverage claim',
    startedAt: new Date(Date.now() - (performance.now() - overallStart)).toISOString(), elapsedMs: Math.round(performance.now() - overallStart),
    resources: { userCpuMicros: process.resourceUsage().userCPUTime - usageStart.userCPUTime, systemCpuMicros: process.resourceUsage().systemCPUTime - usageStart.systemCPUTime, processMaxRssKiB: process.resourceUsage().maxRSS, cpuAndRssScope: 'Node.js runner process; external child CPU/RSS not measured by this runner' },
    counts: { controls: selectedResults.length, controlsPassed, controlsFailed, controlsPartial, operationalFailures: operationFailures, expectedDetectionsChecked, expectedDetectionsMissing, detectionChecksRun, expectationsNotRun, unexpectedFindings },
    controls: selectedResults,
  };
  process.stdout.write(`${JSON.stringify(report)}\n`);
  if (controlsFailed) process.exitCode = 1;
}

main().catch(error => {
  const code = error instanceof Error ? error.message : 'unknown_failure';
  const allowed = ['usage', 'inspector_not_allowed', 'control_not_allowed', 'manifest_schema', 'control_missing', 'real_scans_require_opt_in', 'synthetic_secret_leak', 'synthetic_secret_leak_in_results'];
  const safeCode = allowed.includes(code) || /^expected_detection_accounting:CTRL-\d{3}:[a-z,]+$/.test(code) ? code : 'fixture_or_runner_assertion_failed';
  process.stderr.write(`Control battery failed: ${safeCode}\n`);
  process.exitCode = 1;
});
