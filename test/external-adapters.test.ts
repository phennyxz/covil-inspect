import test from 'node:test';
import assert from 'node:assert/strict';
import { gitleaksExitStatusConsistent, parseGitleaksOutput, parseOsvOutput, parseRetireOutput, parseSemgrepOutput, sanitizeGitleaksJson } from '../src/deterministic/external-adapters.js';
import { InspectionBudget } from '../src/deterministic/budget.js';
import { gitleaksScanArgv, osvScanArgv, retireScanArgv, semgrepScanArgv, runScan } from '../src/deterministic/executor.js';
import { isNamespaceSetupFailure } from '../src/deterministic/sandbox-failure.js';
import { classifyProcessFailure, sanitizeSemgrepProbeDiagnostic } from '../src/deterministic/failure-diagnostic.js';
import { MAX_TRUSTED_RULES_BYTES } from '../src/deterministic/yara.js';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';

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

test('Gitleaks 8.30 report contract uses stdout dash, valid empty arrays, and finding exit code 1', () => {
  const argv = gitleaksScanArgv();
  assert.ok(argv.includes('--report-format=json') && argv.includes('--report-path=-'));
  assert.equal(argv.includes('--report-path=/dev/stdout'), false);
  const empty = parseGitleaksOutput(Buffer.from('[]\n'), paths);
  assert.equal(empty.valid, true);
  assert.deepEqual(empty.findings, []);
  const findingOutput = json([{ RuleID: 'github-pat', File: '/input/assets/cow (1).js', StartLine: 1, Secret: 'synthetic-only-secret', Match: 'ghp_synthetic-only-secret' }]);
  const positive = parseGitleaksOutput(findingOutput, paths);
  assert.equal(positive.valid, true);
  assert.equal(positive.findings.length, 1);
  assert.equal(JSON.stringify(positive.findings).includes('synthetic-only-secret'), false);
  assert.equal(gitleaksExitStatusConsistent(0, 0), true);
  assert.equal(gitleaksExitStatusConsistent(1, 1), true);
  assert.equal(gitleaksExitStatusConsistent(1, 0), false);
  assert.equal(gitleaksExitStatusConsistent(0, 1), false);
});

test('Retire.js 6.1 JSON parser reads identifiers nested under detection vulnerabilities', () => {
  const nativePositive = { version: '6.1.2', start: '2026-11-30T00:00:00.000Z', data: [{ file: '/input/assets/cow (1).js', results: [{ version: '1.8.3', component: 'jquery', npmname: 'jquery', detection: 'filename', vulnerabilities: [{ severity: 'medium', identifiers: { CVE: ['CVE-2026-1234'], summary: 'description is intentionally not normalized' }, info: ['https://example.invalid/advisory'] }, { severity: 'low', identifiers: { retid: '73', summary: 'second advisory' } }] }] }], messages: [], errors: [], time: 0.071, vulnerabilityRepositories: [] };
  const parsed = parseRetireOutput(json(nativePositive), paths);
  assert.equal(parsed.valid, true);
  assert.deepEqual(parsed.findings.map(item => item.value), ['jquery@1.8.3']);
  const nativeNegative = parseRetireOutput(json({ version: '6.1.2', data: [], messages: [], errors: [], time: 0.005 }), paths);
  assert.equal(nativeNegative.valid, true);
  assert.deepEqual(nativeNegative.findings, []);
  assert.equal(parseRetireOutput(json([{ file: '/input/not-submitted.js', results: [{ summary: 'x' }] }]), paths).valid, false);
  assert.equal(parseRetireOutput(json({ data: [{ file: '/input/assets/cow (1).js', results: [{ version: '1.8.3', component: 'jquery', detection: 'filename', vulnerabilities: [{ identifiers: 'malformed' }] }] }], errors: [] }), paths).valid, false);
  assert.equal(parseRetireOutput(json({ data: [{ file: '/input/assets/cow (1).js', results: [{ version: '1.8.3', component: 'jquery', detection: 'filename', vulnerabilities: [{ identifiers: { CVE: ['NOT-A-CVE'] } }] }] }], errors: [] }), paths).valid, false);
  assert.equal(parseRetireOutput(json({ data: [{ file: '/input/not-submitted.js', results: [{ version: '1.8.3', component: 'jquery', detection: 'filename', vulnerabilities: [{ identifiers: { CVE: ['CVE-2026-1234'] } }] }] }], errors: [] }), paths).valid, false);
  assert.equal(parseRetireOutput(Buffer.from('[] trailing'), paths).valid, false);
});

test('Semgrep parser preserves positions while confining findings to the input set', () => {
  const parsed = parseSemgrepOutput(json({ results: [{ check_id: 'covil.rule', path: 'assets/cow (1).js', start: { line: 3, col: 2 } }], errors: [] }), paths);
  assert.equal(parsed.valid, true);
  assert.deepEqual(parsed.findings[0]?.location, { path: 'assets/cow (1).js', line: 3, column: 2 });
  const qualified = parseSemgrepOutput(json({ results: [{ check_id: 'rules.covil.javascript.dynamic-eval-indicator', path: 'assets/cow (1).js', start: { line: 3, col: 2 } }], errors: [] }), paths);
  assert.equal(qualified.valid, true);
  assert.equal(qualified.findings[0]?.value, 'rules.covil.javascript.dynamic-eval-indicator');
  assert.equal(qualified.findings.some(item => item.value === 'covil.javascript.dynamic-eval-indicator'), false);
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

test('operational diagnostics classify probe and scan startup causes without retaining native output', () => {
  const cases = [
    ['bwrap: Creating new namespace failed: Operation not permitted', 'namespace_unavailable'],
    ['bwrap: bind source path /opt/foo does not exist', 'mount_source_missing'],
    ['Error: Cannot find module meriyah', 'dependency_missing'],
    ['unknown flag: --made-up', 'arguments_rejected'],
    ['resource temporarily unavailable', 'resource_exhausted'],
    ['could not load db for npm ecosystem', 'database_unavailable'],
    ['No package sources found', 'manifest_not_found'],
    ['invalid rule syntax', 'rules_invalid'],
  ] as const;
  for (const [message, expected] of cases) {
    const code = classifyProcessFailure(Buffer.from(message), 'scan');
    assert.equal(code, expected);
    assert.equal(JSON.stringify({ code }).includes(message), false);
  }
  assert.equal(classifyProcessFailure(Buffer.from('error while loading shared libraries'), 'probe'), 'runtime_incompatible');
  assert.equal(classifyProcessFailure(Buffer.from('exit status 2'), 'probe'), 'probe_failed');
  assert.equal(classifyProcessFailure(Buffer.from('exec /bin/sh: no such file or directory'), 'probe'), 'runtime_missing');
  const safeMessage = sanitizeSemgrepProbeDiagnostic(Buffer.from("FileNotFoundError: '/home/private-user/.config/semgrep/settings.yml' token=sentinel-secret"));
  assert.match(safeMessage, /FileNotFoundError/);
  assert.equal(safeMessage.includes('private-user'), false);
  assert.equal(safeMessage.includes('sentinel-secret'), false);
  const ocaml = sanitizeSemgrepProbeDiagnostic(Buffer.from([
    'Fatal error: exception Unix.Unix_error(Unix.ENOENT, "open", "/home/private-user/.config/semgrep/settings.yml")',
    'Raised at Dune__exe__Main.run in file "OSS/src/main/Main.ml", line 121',
    'Called from Dune__exe__Main in file "OSS/src/main/Main.ml", lines 105-127, characters 2-24',
  ].join('\n')));
  assert.match(ocaml, /Fatal error/);
  assert.match(ocaml, /Unix\.Unix_error/);
  assert.doesNotMatch(ocaml, /Called from|Raised at|private-user/);
  assert.equal(sanitizeSemgrepProbeDiagnostic(Buffer.from('Called from Dune__exe__Main in Main.ml, line 2')), 'no_causal_runtime_diagnostic');
  assert.match(sanitizeSemgrepProbeDiagnostic(Buffer.from('Sys_error("token=synthetic-private")')), /Sys_error/);
  assert.doesNotMatch(sanitizeSemgrepProbeDiagnostic(Buffer.from('Sys_error("token=synthetic-private")')), /synthetic-private/);
  assert.match(sanitizeSemgrepProbeDiagnostic(Buffer.from('bwrap: No permissions to create new namespace')), /namespace/);
});

test('trusted YARA limit matches the preparer limit and is distinct from VLG limits', async () => {
  assert.equal(MAX_TRUSTED_RULES_BYTES, 512 * 1024 * 1024);
  const utils = await readFile(resolve('scripts/scanner-data-utils.py'), 'utf8');
  assert.match(utils, /MAX_YARA_BYTES\s*=\s*512\s*\*\s*1024\s*\*\s*1024/);
  assert.ok(MAX_TRUSTED_RULES_BYTES > 64 * 1024 * 1024);
});

test('OSV 2.7.1 runner uses verified offline DB flags and treats empty manifests as partial coverage', () => {
  const args = osvScanArgv();
  assert.ok(args.includes('--offline') && args.includes('--offline-vulnerabilities'));
  assert.ok(args.includes('--data-source=native') && args.includes('--allow-no-lockfiles') && args.includes('--all-packages'));
  assert.equal(args.includes('--download-offline-databases'), false);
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

test('Retire verbose reports identified clean libraries without vulnerability findings',()=>{
  const native=json({data:[{file:'/input/assets/cow (1).js',results:[{component:'example',version:'2.0.0',detection:'filename',vulnerabilities:[]}]}],errors:[]});
  assert.deepEqual(parseRetireOutput(native,paths),{valid:true,findings:[]});
  assert.ok(retireScanArgv().includes('--verbose'));
  assert.ok(retireScanArgv().includes('--nocache'));
});
test('OSV all-packages report accepts clean dependency identity but rejects missing identity',()=>{
  const result=(pkg:unknown)=>json({results:[{source:{path:'/input/deps/package-lock.json'},packages:[pkg]}]});
  assert.deepEqual(parseOsvOutput(result({package:{name:'example',version:'2.0.0',ecosystem:'npm'}}),paths),{valid:true,findings:[]});
  assert.equal(parseOsvOutput(result({package:{name:'example'}}),paths).valid,false);
});
test('Semgrep verbose execution uses single job and local rules only',()=>{
  const args=semgrepScanArgv();
  for(const flag of ['--jobs=1','--verbose','--metrics=off','--disable-version-check','--config=/rules/semgrep.yml'])assert.ok(args.includes(flag));
  assert.equal(args.at(-1),'/input');
});

test('Retire 6.1.2 verbose clean component may omit vulnerabilities, but malformed values are rejected',()=>{
  const component={component:'jquery',version:'3.7.1',detection:'filename'};
  const report=(item:unknown)=>json({version:'6.1.2',data:[{file:'/input/assets/cow (1).js',results:[item]}],errors:[],messages:[]});
  assert.deepEqual(parseRetireOutput(report(component),paths),{valid:true,findings:[]});
  for(const vulnerabilities of [null,{},'invalid'])assert.equal(parseRetireOutput(report({...component,vulnerabilities}),paths).valid,false);
});
