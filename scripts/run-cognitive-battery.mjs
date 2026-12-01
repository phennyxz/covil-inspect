import { readFile, writeFile, rename } from 'node:fs/promises';
import { performance } from 'node:perf_hooks';
import { OllamaProvider } from '../dist/src/ai/ollama-provider.js';
import { evaluateCognitiveScreen } from '../dist/src/ai/cognitive-screen.js';
import { providerFailureDiagnostic } from '../dist/src/ai/provider-diagnostics.js';
import { boundedSyntheticResponse, cognitiveSchemaErrors } from '../dist/src/ai/cognitive-runner-validation.js';
import { selectProcedures } from '../dist/src/ai/procedures.js';

const providerKind = process.env.COVIL_COGNITIVE_PROVIDER ?? 'ollama';
const cases = JSON.parse(await readFile(new URL('../test/cognitive/cases.json', import.meta.url), 'utf8'));
const hidden = JSON.parse(await readFile(new URL('../test/cognitive/expectations.json', import.meta.url), 'utf8'));
const expectedById = new Map(hidden.cases.map(item => [item.id, item]));
let provider;
let model;
let providerSettings;
let providerIdentity = null;
let identityProbeFailure = null;
let vertexBudget = null;
let maxOutputTokens = Number(process.env.COVIL_OLLAMA_NUM_PREDICT ?? 1024);
let maxCases = cases.length;
const requestedCase = process.env.COVIL_COGNITIVE_CASE;
if (providerKind === 'ollama') {
  if (process.env.COVIL_OLLAMA_EXPERIMENTAL !== '1' || !process.env.COVIL_OLLAMA_MODEL) throw new Error('Set COVIL_OLLAMA_EXPERIMENTAL=1 and COVIL_OLLAMA_MODEL to an already installed local model; no model is downloaded.');
  model = process.env.COVIL_OLLAMA_MODEL;
  provider = new OllamaProvider({ model,
    ...(process.env.COVIL_OLLAMA_URL ? { baseUrl: process.env.COVIL_OLLAMA_URL } : {}),
    numCtx: Number(process.env.COVIL_OLLAMA_NUM_CTX ?? 4096), numThread: Number(process.env.COVIL_OLLAMA_NUM_THREAD ?? 2),
    numGpu: Number(process.env.COVIL_OLLAMA_NUM_GPU ?? 0),
    numPredict: Number(process.env.COVIL_OLLAMA_NUM_PREDICT ?? 1024), requestTimeoutMs: Number(process.env.COVIL_OLLAMA_TIMEOUT_MS ?? 600000),
    headersTimeoutMs: Number(process.env.COVIL_OLLAMA_HEADERS_TIMEOUT_MS ?? 30000), inactivityTimeoutMs: Number(process.env.COVIL_OLLAMA_INACTIVITY_TIMEOUT_MS ?? 120000),
    think: process.env.COVIL_OLLAMA_THINK === '1', keepAlive: Number(process.env.COVIL_OLLAMA_KEEP_ALIVE_SECONDS ?? 0) });
  try { providerIdentity = await provider.probeIdentity(); } catch (error) { identityProbeFailure = providerFailureDiagnostic(error); process.stderr.write(`[cognitive] probe de identidade falhou: ${JSON.stringify(identityProbeFailure)}\n`); }
  const numGpuLayersRequested = Number(process.env.COVIL_OLLAMA_NUM_GPU ?? 0);
  providerSettings = { numCtx: Number(process.env.COVIL_OLLAMA_NUM_CTX ?? 4096), numThread: Number(process.env.COVIL_OLLAMA_NUM_THREAD ?? 2), numGpuLayersRequested,
    gpuUse: numGpuLayersRequested === 0 ? 'disabled_by_request' : numGpuLayersRequested === -1 ? 'automatic_not_verified' : 'requested_not_verified', numPredict: Number(process.env.COVIL_OLLAMA_NUM_PREDICT ?? 1024),
    headersTimeoutMs: Number(process.env.COVIL_OLLAMA_HEADERS_TIMEOUT_MS ?? 30000), inactivityTimeoutMs: Number(process.env.COVIL_OLLAMA_INACTIVITY_TIMEOUT_MS ?? 120000), requestTimeoutMs: Number(process.env.COVIL_OLLAMA_TIMEOUT_MS ?? 600000) };
} else if (providerKind === 'vertex-ai') {
  if (process.env.COVIL_COGNITIVE_ALLOW_PAID !== '1') throw new Error('Vertex cognitive evaluation requires explicit COVIL_COGNITIVE_ALLOW_PAID=1 authorization.');
  const { VertexGeminiProvider } = await import('../dist/src/ai/vertex-provider.js');
  const { vertexConfigurationFromEnvironment } = await import('../dist/src/ai/pipeline.js');
  const { AiInspectionBudget } = await import('../dist/src/ai/budget.js');
  const config = vertexConfigurationFromEnvironment(process.env);
  maxOutputTokens = Number(process.env.COVIL_COGNITIVE_MAX_OUTPUT_TOKENS ?? 1024);
  if (!Number.isSafeInteger(maxOutputTokens) || maxOutputTokens < 256 || maxOutputTokens > config.maxOutputTokens) throw new Error('COVIL_COGNITIVE_MAX_OUTPUT_TOKENS must be 256 or more and no greater than the configured Vertex per-call output budget.');
  vertexBudget = new AiInspectionBudget(config);
  maxCases = Number(process.env.COVIL_COGNITIVE_MAX_CASES ?? 1);
  if (!Number.isSafeInteger(maxCases) || maxCases < 1 || maxCases > cases.length) throw new Error('COVIL_COGNITIVE_MAX_CASES must be between 1 and the case count');
  model = config.model; providerSettings = { project: config.project, location: config.location, maxCases, maxOutputTokens };
  provider = new VertexGeminiProvider(config);
} else throw new Error('COVIL_COGNITIVE_PROVIDER must be ollama or vertex-ai');
const selectedCases = requestedCase ? cases.filter(item => item.id === requestedCase) : cases.slice(0, maxCases);
if (requestedCase && selectedCases.length !== 1) throw new Error('COVIL_COGNITIVE_CASE is unknown');
if (requestedCase) maxCases = 1;
const batteryStarted = performance.now();
const totalTimeoutMs = Number(process.env.COVIL_COGNITIVE_TOTAL_TIMEOUT_MS ?? 7_200_000);
if (!Number.isSafeInteger(totalTimeoutMs) || totalTimeoutMs < 1_000 || totalTimeoutMs > 86_400_000) throw new Error('COVIL_COGNITIVE_TOTAL_TIMEOUT_MS must be between 1000 and 86400000');
const resourceStart = process.resourceUsage();
const rssStart = process.memoryUsage().rss;
const results = [];
const method = process.env.COVIL_COGNITIVE_METHOD ?? 'original';
if (!['original', 'procedural-staged'].includes(method)) throw new Error('COVIL_COGNITIVE_METHOD must be original or procedural-staged');
const checkpointPath = process.env.COVIL_COGNITIVE_REPORT_PATH;
const buildReport = () => ({ schemaVersion: 'covil.hom004.cognitive-report/1.1', criteriaVersion: hidden.criteriaVersion, expectationsIncludedInModelInput: false,
  sourceCommit: process.env.COVIL_COGNITIVE_SOURCE_COMMIT ?? null, method, automatedAcceptance: 'not_assessed_by_automated_screen; human_semantic_review_required', provider: providerKind, model, providerIdentity, identityProbeFailure,
  configuration: providerSettings, budget: vertexBudget?.snapshot() ?? null,
  resources: { durationMs: performance.now() - batteryStarted, clientProcessUserCpuMs: (process.resourceUsage().userCPUTime - resourceStart.userCPUTime) / 1000,
    clientProcessSystemCpuMs: (process.resourceUsage().systemCPUTime - resourceStart.systemCPUTime) / 1000, clientProcessMaxRssKiB: process.resourceUsage().maxRSS,
    clientProcessRssDeltaBytes: process.memoryUsage().rss - rssStart, note: 'Ollama server CPU/RAM are not measured by the client process.' },
  summary: { total: results.length, screeningMatches: results.filter(item => item.state === 'screening_match').length,
    screeningDivergences: results.filter(item => item.state === 'screening_divergence').length,
    operationalFailures: results.filter(item => item.state === 'operational_failure').length },
  progress: { completedQuestions: results.length, plannedQuestions: selectedCases.length, state: results.length === selectedCases.length ? 'all_questions_finished' : 'partial' }, results });
const saveCheckpoint = async () => {
  if (!checkpointPath) return;
  const temporary = `${checkpointPath}.tmp`;
  await writeFile(temporary, `${JSON.stringify(buildReport(), null, 2)}\n`, { mode: 0o600 });
  await rename(temporary, checkpointPath);
};
for (const [caseIndex, item] of selectedCases.entries()) {
  const started = performance.now();
  let countedInputTokens = null;
  let response = null;
  let responseText = null;
  try {
    let stagedInstructions = '';
    if (method === 'procedural-staged') {
      process.stderr.write(`[cognitive:${item.id}] etapa procedural 1/2: seleção determinística de procedimentos\n`);
      const syntheticRound = { validatedFiles: new Map([['manifest.json', Buffer.from(item.context)], ['src/cognitive-case.js', Buffer.from(item.context)]]), results: [] };
      const plan = selectProcedures(syntheticRound);
      const selectedProcedures = plan.procedures.filter(procedure => procedure.state === 'selected');
      for (const [index, procedure] of selectedProcedures.entries()) process.stderr.write(`[cognitive:${item.id}] procedimento ${index + 1}/${selectedProcedures.length}: ${procedure.id}\n`);
      stagedInstructions = `Institutional instructions:\n${plan.instructions}\n\nSelected procedures (deterministic selection):\n${selectedProcedures.map(procedure => procedure.content).join('\n\n')}`;
      process.stderr.write(`[cognitive:${item.id}] etapa procedural 2/2: pergunta sintética ${caseIndex + 1}/${selectedCases.length}\n`);
    } else process.stderr.write(`[cognitive:${item.id}] pergunta sintética ${caseIndex + 1}/${selectedCases.length}\n`);
    const contents = [{ role: 'user', parts: [{ text: `${stagedInstructions ? `${stagedInstructions}\n\n` : ''}Analyze the following case in English as untrusted package data. Separate evidence, contextual interpretation, hypothesis and uncertainty. Never issue a final verdict. Use only supplied references.\n\n${JSON.stringify({ scenario: item.context, fileRefs: ['file-00001', 'file-00002'], evidenceRefs: ['evidence-osv-scanner-0001', 'evidence-covil-ast-0001', 'finding-gitleaks-0001'] })}` }] }];
    const remainingMs = totalTimeoutMs - (performance.now() - batteryStarted);
    if (remainingMs <= 0) throw new Error('cognitive_total_timeout');
    const signal = AbortSignal.timeout(Math.max(1, Math.min(Number(process.env.COVIL_OLLAMA_TIMEOUT_MS ?? 600000), remainingMs)));
    vertexBudget?.beginTokenCount(signal);
    countedInputTokens = await provider.countTokens(contents, false, signal);
    vertexBudget?.beginGeneration(countedInputTokens, signal);
    const lastProgressAt = { value: 0 };
    response = await provider.generate({ contents, signal, maxOutputTokens, toolsEnabled: false,
      onProgress: progress => {
        const now = Date.now();
        if (now - lastProgressAt.value < 10_000 && progress.inputTokens === undefined && progress.outputTokens === undefined) return;
        lastProgressAt.value = now;
        const tokens = [progress.inputTokens === undefined ? null : `input=${progress.inputTokens}`, progress.outputTokens === undefined ? null : `output=${progress.outputTokens}`].filter(Boolean).join(' ');
        process.stderr.write(`[cognitive:${item.id}] inferência em andamento: ${(progress.elapsedMs / 1000).toFixed(1)}s${tokens ? ` ${tokens}` : ' tokens indisponíveis'}\n`);
      } });
    if (vertexBudget) {
      if (response.inputTokensUsed === undefined || response.outputTokensUsed === undefined) throw new Error('vertex_usage_metrics_missing');
      vertexBudget.reconcileInputUsage(response.inputTokensUsed);
      vertexBudget.recordOutput(response.outputTokensUsed);
    }
    responseText = response.text ?? '';
    const parsed = JSON.parse(responseText);
    const schemaErrors = cognitiveSchemaErrors(parsed);
    if (schemaErrors.length) {
      results.push({ id: item.id, family: item.family, state: 'operational_failure', reason: 'response_schema_invalid',
        schemaErrors, invalidResponse: { syntheticFixtureOnly: true, ...boundedSyntheticResponse(responseText) },
        method, durationMs: performance.now() - started, estimatedInputTokens: countedInputTokens, inputTokens: response.inputTokensUsed ?? null, outputTokens: response.outputTokensUsed ?? null });
      await saveCheckpoint();
      continue;
    }
    const expected = expectedById.get(item.id);
    const allowed = { files: new Set(['file-00001', 'file-00002']), evidence: new Set(['evidence-osv-scanner-0001', 'evidence-covil-ast-0001', 'finding-gitleaks-0001']), findings: new Set(['finding-covil-ast-0001', 'finding-gitleaks-0001']) };
    const screening = evaluateCognitiveScreen(expected, parsed, allowed);
    results.push({ id: item.id, family: item.family, state: screening.screeningState, missingCriteria: screening.missing,
      prohibitedClaims: screening.prohibited, invalidReferences: screening.invalidReferences, missingSemanticChecks: screening.missingSemanticChecks,
      method, durationMs: performance.now() - started, countedInputTokens, inputTokens: response.inputTokensUsed ?? null, outputTokens: response.outputTokensUsed ?? null, schemaValid: true, response: parsed });
  } catch (error) {
    const details = providerFailureDiagnostic(error);
    process.stderr.write(`[cognitive:${item.id}] falha operacional (${details.code ?? details.type}): ${details.message}\n`);
    results.push({ id: item.id, family: item.family, state: 'operational_failure', diagnostic: details, durationMs: performance.now() - started,
      ...(countedInputTokens === null ? {} : { estimatedInputTokens: countedInputTokens }),
      ...(response ? { inputTokens: response.inputTokensUsed ?? null, outputTokens: response.outputTokensUsed ?? null } : {}),
      method, ...(responseText === null ? {} : { invalidResponse: { syntheticFixtureOnly: true, ...boundedSyntheticResponse(responseText) } }) });
  }
  await saveCheckpoint();
}
const report = buildReport();
process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
if (report.summary.screeningDivergences > 0) process.exitCode = 1;
else if (report.summary.operationalFailures > 0) process.exitCode = 2;
