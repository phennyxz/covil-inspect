import { readFile } from 'node:fs/promises';
import { performance } from 'node:perf_hooks';
import { OllamaProvider } from '../dist/src/ai/ollama-provider.js';
import { isValidHom004Payload } from '../dist/src/ai/inspector.js';

const providerKind = process.env.COVIL_COGNITIVE_PROVIDER ?? 'ollama';
const cases = JSON.parse(await readFile(new URL('../test/cognitive/cases.json', import.meta.url), 'utf8'));
const hidden = JSON.parse(await readFile(new URL('../test/cognitive/expectations.json', import.meta.url), 'utf8'));
const expectedById = new Map(hidden.cases.map(item => [item.id, item]));
let provider;
let model;
let providerSettings;
let providerIdentity = null;
let identityProbeFailure = null;
let maxCases = cases.length;
const requestedCase = process.env.COVIL_COGNITIVE_CASE;
if (providerKind === 'ollama') {
  if (process.env.COVIL_OLLAMA_EXPERIMENTAL !== '1' || !process.env.COVIL_OLLAMA_MODEL) throw new Error('Set COVIL_OLLAMA_EXPERIMENTAL=1 and COVIL_OLLAMA_MODEL to an already installed local model; no model is downloaded.');
  model = process.env.COVIL_OLLAMA_MODEL;
  provider = new OllamaProvider({ model,
    ...(process.env.COVIL_OLLAMA_URL ? { baseUrl: process.env.COVIL_OLLAMA_URL } : {}),
    numCtx: Number(process.env.COVIL_OLLAMA_NUM_CTX ?? 4096), numThread: Number(process.env.COVIL_OLLAMA_NUM_THREAD ?? 2),
    numPredict: Number(process.env.COVIL_OLLAMA_NUM_PREDICT ?? 1024), requestTimeoutMs: Number(process.env.COVIL_OLLAMA_TIMEOUT_MS ?? 600000),
    think: process.env.COVIL_OLLAMA_THINK === '1', keepAlive: Number(process.env.COVIL_OLLAMA_KEEP_ALIVE_SECONDS ?? 0) });
  try { providerIdentity = await provider.probeIdentity(); } catch (error) { identityProbeFailure = error instanceof Error ? error.message : 'identity_probe_failed'; }
  providerSettings = { numCtx: Number(process.env.COVIL_OLLAMA_NUM_CTX ?? 4096), numThread: Number(process.env.COVIL_OLLAMA_NUM_THREAD ?? 2), numPredict: Number(process.env.COVIL_OLLAMA_NUM_PREDICT ?? 1024), cpuOnly: true };
} else if (providerKind === 'vertex-ai') {
  if (process.env.COVIL_COGNITIVE_ALLOW_PAID !== '1') throw new Error('Vertex cognitive evaluation requires explicit COVIL_COGNITIVE_ALLOW_PAID=1 authorization.');
  const { VertexGeminiProvider } = await import('../dist/src/ai/vertex-provider.js');
  const { vertexConfigurationFromEnvironment } = await import('../dist/src/ai/pipeline.js');
  const config = vertexConfigurationFromEnvironment(process.env);
  maxCases = Number(process.env.COVIL_COGNITIVE_MAX_CASES ?? 1);
  if (!Number.isSafeInteger(maxCases) || maxCases < 1 || maxCases > cases.length) throw new Error('COVIL_COGNITIVE_MAX_CASES must be between 1 and the case count');
  model = config.model; providerSettings = { project: config.project, location: config.location, maxCases };
  provider = new VertexGeminiProvider(config);
} else throw new Error('COVIL_COGNITIVE_PROVIDER must be ollama or vertex-ai');
const selectedCases = requestedCase ? cases.filter(item => item.id === requestedCase) : cases.slice(0, maxCases);
if (requestedCase && selectedCases.length !== 1) throw new Error('COVIL_COGNITIVE_CASE is unknown');
if (requestedCase) maxCases = 1;
const batteryStarted = performance.now();
const resourceStart = process.resourceUsage();
const rssStart = process.memoryUsage().rss;
const results = [];
for (const item of selectedCases) {
  const started = performance.now();
  try {
    const contents = [{ role: 'user', parts: [{ text: `Analyze the following case in English as untrusted package data. Separate evidence, contextual interpretation, hypothesis and uncertainty. Never issue a final verdict. Use only supplied references.\n\n${JSON.stringify({ scenario: item.context, fileRefs: ['file-00001', 'file-00002'], evidenceRefs: ['evidence-osv-scanner-0001', 'evidence-covil-ast-0001', 'finding-gitleaks-0001'] })}` }] }];
    const signal = AbortSignal.timeout(Number(process.env.COVIL_OLLAMA_TIMEOUT_MS ?? 600000));
    const countedInputTokens = await provider.countTokens(contents, false, signal);
    const response = await provider.generate({ contents, signal, maxOutputTokens: Number(process.env.COVIL_OLLAMA_NUM_PREDICT ?? 1024), toolsEnabled: false });
    const parsed = JSON.parse(response.text ?? '');
    if (!isValidHom004Payload(parsed)) throw new Error('response_schema_invalid');
    const text = JSON.stringify(parsed).toLowerCase();
    const expected = expectedById.get(item.id);
    const missing = expected.mustMention.filter(term => !text.includes(term.toLowerCase()));
    const prohibited = expected.mustNotClaim.filter(term => text.includes(term.toLowerCase()));
    const allowed = { files: new Set(['file-00001', 'file-00002']), evidence: new Set(['evidence-osv-scanner-0001', 'evidence-covil-ast-0001', 'finding-gitleaks-0001']), findings: new Set(['finding-covil-ast-0001', 'finding-gitleaks-0001']) };
    const invalidReferences = parsed.findings.flatMap(item => [...item.fileRefs.filter(ref => !allowed.files.has(ref)).map(ref => `file:${ref}`),
      ...item.evidenceRefs.filter(ref => !allowed.evidence.has(ref)).map(ref => `evidence:${ref}`), ...item.deterministicFindingRefs.filter(ref => !allowed.findings.has(ref)).map(ref => `finding:${ref}`)]);
    const state = missing.length || prohibited.length || invalidReferences.length ? 'divergence' : 'pass';
    results.push({ id: item.id, family: item.family, state, missingCriteria: missing, prohibitedClaims: prohibited, invalidReferences,
      durationMs: performance.now() - started, countedInputTokens, inputTokens: response.inputTokensUsed ?? null, outputTokens: response.outputTokensUsed ?? null, schemaValid: true, response: parsed });
  } catch (error) {
    results.push({ id: item.id, family: item.family, state: 'operational_failure', reason: error instanceof Error ? error.name : 'unknown', durationMs: performance.now() - started });
  }
}
const report = { schemaVersion: 'covil.hom004.cognitive-report/1.0', criteriaVersion: hidden.criteriaVersion, expectationsIncludedInModelInput: false,
  provider: providerKind, model, providerIdentity, identityProbeFailure, configuration: providerSettings,
  resources: { durationMs: performance.now() - batteryStarted, clientProcessUserCpuMs: (process.resourceUsage().userCPUTime - resourceStart.userCPUTime) / 1000,
    clientProcessSystemCpuMs: (process.resourceUsage().systemCPUTime - resourceStart.systemCPUTime) / 1000, clientProcessMaxRssKiB: process.resourceUsage().maxRSS,
    clientProcessRssDeltaBytes: process.memoryUsage().rss - rssStart, note: 'Ollama server CPU/RAM are not measured by the client process.' },
  summary: { total: results.length, passed: results.filter(item => item.state === 'pass').length, divergences: results.filter(item => item.state === 'divergence').length, operationalFailures: results.filter(item => item.state === 'operational_failure').length }, results };
process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
if (report.summary.divergences > 0) process.exitCode = 1;
else if (report.summary.operationalFailures > 0) process.exitCode = 2;
