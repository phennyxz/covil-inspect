import { strict as assert } from 'node:assert';
import { execFileSync, spawn } from 'node:child_process';
import { readFileSync, unlinkSync } from 'node:fs';
import { createServer } from 'node:http';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';
import { evaluateCognitiveScreen } from '../src/ai/cognitive-screen.js';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..');

test('cognitive single-model runner requires explicit opt-in and never falls back to model downloads', () => {
  const env = { ...process.env };
  delete env.COVIL_OLLAMA_EXPERIMENTAL;
  delete env.COVIL_OLLAMA_MODEL;
  assert.throws(() => execFileSync(process.execPath, ['scripts/run-cognitive-battery.mjs'], { cwd: root, env, encoding: 'utf8' }), /already installed local model; no model is downloaded/);
});

test('Vertex procedural-staged is separately gated as experimental and cannot run by default', () => {
  const env: NodeJS.ProcessEnv = { ...process.env, COVIL_COGNITIVE_PROVIDER: 'vertex-ai', COVIL_COGNITIVE_METHOD: 'procedural-staged', COVIL_COGNITIVE_ALLOW_PAID: '1' };
  delete env.COVIL_COGNITIVE_VERTEX_STAGED_EXPERIMENTAL;
  assert.throws(() => execFileSync(process.execPath, ['scripts/run-cognitive-battery.mjs'], { cwd: root, env, encoding: 'utf8' }), /procedural-staged is experimental/);
});

test('Vertex procedural-staged cannot silently exceed its nine-generation COG-001 budget across cases', () => {
  const env: NodeJS.ProcessEnv = { ...process.env, COVIL_COGNITIVE_PROVIDER: 'vertex-ai', COVIL_COGNITIVE_METHOD: 'procedural-staged',
    COVIL_COGNITIVE_ALLOW_PAID: '1', COVIL_COGNITIVE_VERTEX_STAGED_EXPERIMENTAL: '1', COVIL_GEMINI_PROJECT: 'covil-test-project',
    COVIL_COGNITIVE_MAX_CASES: '2' };
  assert.throws(() => execFileSync(process.execPath, ['scripts/run-cognitive-battery.mjs'], { cwd: root, env, encoding: 'utf8' }), /accepts one synthetic case/);
});

test('staged HTTP 400 INVALID_ARGUMENT is operational, stops later stages, and is excluded from cognitive divergence', async () => {
  const { isSharedStructuralIncompatibility, stagedCaseState, summarizeCognitiveCases } = await import('../src/ai/cognitive-runner-state.js');
  const invalidArgument = Object.assign(new Error('Vertex returned INVALID_ARGUMENT for responseJsonSchema'), { status: 400 });
  assert.equal(isSharedStructuralIncompatibility(invalidArgument), true);
  assert.equal(isSharedStructuralIncompatibility(Object.assign(new Error('quota exhausted'), { status: 429 })), false);
  assert.equal(isSharedStructuralIncompatibility(Object.assign(new Error('INVALID_ARGUMENT'), { status: 503 })), false);
  assert.equal(stagedCaseState(true, 'screening_divergence'), 'operational_failure');
  const summary = summarizeCognitiveCases([{ method: 'procedural-staged', state: 'operational_failure', stageTrace: [
    { state: 'failed', failureKind: 'provider_operation' }, ...Array.from({ length: 8 }, () => ({ state: 'omitted' })),
  ] }]);
  assert.equal(summary.operationalFailures, 1, 'count only the failed provider operation, not the skipped follow-up questions');
  assert.equal(summary.operationalFailureCases, 1);
  assert.equal(summary.omittedQuestions, 8);
  assert.equal(summary.screeningDivergences, 0, 'operational failure is excluded from cognitive divergence counts');
  const timeoutSummary = summarizeCognitiveCases([{ method: 'procedural-staged', state: 'operational_failure', stageTrace: [
    { state: 'omitted', reason: 'aggregate_timeout_before_question' },
    { state: 'omitted', reason: 'aggregate_timeout_before_question' },
  ] }]);
  assert.equal(timeoutSummary.operationalFailures, 1, 'one budget exhaustion is one operational event even when multiple questions are omitted');
  assert.equal(timeoutSummary.omittedQuestions, 2);
  const invalidOutputSummary = summarizeCognitiveCases([{ method: 'procedural-staged', state: 'screening_divergence', stageTrace: [
    { state: 'failed', failureKind: 'invalid_model_output' },
  ] }]);
  assert.equal(invalidOutputSummary.operationalFailures, 0);
  assert.equal(invalidOutputSummary.screeningDivergences, 1, 'invalid model content remains a cognitive screening result');
});

test('missing Vertex usage metrics remain unknown while the full output reservation is retained', async () => {
  const { AiInspectionBudget } = await import('../src/ai/budget.js');
  const { reconcileAvailableUsage } = await import('../src/ai/cognitive-runner-state.js');
  const budget = new AiInspectionBudget({
    project: 'covil-test-project', location: 'global', model: 'gemini-3.8-flash',
    requestTimeoutMs: 180000, maxWallMs: 600000, maxInputTokens: 19000, maxOutputTokens: 1024,
    maxTotalOutputTokens: 1024, maxGenerationCalls: 1, maxRetries: 0, maxComplementaryAnalyses: 3,
    maxEstimatedCostUsd: 0.045225,
  });
  budget.beginTokenCount();
  budget.beginGeneration(3586, undefined, 1024);
  reconcileAvailableUsage(budget, {});
  const snapshot = budget.snapshot();
  assert.equal(snapshot.inputUsageState, 'unavailable');
  assert.equal(snapshot.outputUsageState, 'unavailable');
  assert.equal(snapshot.inputTokensConfirmed, 0, 'counter is not confirmation that provider usage was zero');
  assert.equal(snapshot.outputTokens, 0, 'counter is not confirmation that provider usage was zero');
  assert.ok(snapshot.estimatedCostUsd >= 0.013059, 'worst-case output reservation remains in the estimate');
  assert.equal(snapshot.generationCalls, 1);
  assert.equal(snapshot.countTokenRequests, 1);
});

test('synthetic response metadata distinguishes MAX_TOKENS, invalid JSON, and unknown usage', async () => {
  const { parseSyntheticProviderOutput, syntheticProviderCompletionMetadata } = await import('../src/ai/cognitive-runner-validation.js');
  assert.deepEqual(parseSyntheticProviderOutput('{"ok":true}', 'MAX_TOKENS'), { status: 'output_limit_reached', jsonValid: true });
  const malformed = parseSyntheticProviderOutput('{"ok":', 'STOP');
  assert.equal(malformed.status, 'invalid_json');
  if (malformed.status === 'invalid_json') assert.match(malformed.parseError, /JSON/);
  assert.deepEqual(parseSyntheticProviderOutput('{"ok":true}', undefined), { status: 'json_valid', value: { ok: true } });
  const metadata = syntheticProviderCompletionMetadata({ finishReason: 'STOP', usage: { promptTokenCount: 7 }, inputTokensUsed: 7 });
  assert.equal(metadata.finishReason, 'STOP');
  assert.equal(metadata.inputUsageState, 'complete');
  assert.equal(metadata.outputUsageState, 'unavailable');
  assert.deepEqual(metadata.usage, { promptTokenCount: 7, candidatesTokenCount: null, thoughtsTokenCount: null, totalTokenCount: null, outputTokensUsed: null });
  const partialMetrics = syntheticProviderCompletionMetadata({ usage: { candidatesTokenCount: 6 } });
  assert.equal(partialMetrics.outputUsageState, 'partial');
  assert.equal(partialMetrics.usage.candidatesTokenCount, 6);
  assert.equal(partialMetrics.usage.outputTokensUsed, null, 'do not derive a full output count when reasoning-token usage is absent');
});

test('cognitive request timeout rounds fractional deadline remainder down for AbortSignal.timeout', async () => {
  const { boundedTimeoutMs } = await import('../src/ai/cognitive-runner-validation.js');
  assert.equal(boundedTimeoutMs(120000, 119893.915431), 119893);
  assert.equal(boundedTimeoutMs(1000, 500.9), 500);
  assert.equal(boundedTimeoutMs(1000, 0.5), 1);
  assert.equal(Number.isInteger(boundedTimeoutMs(120000, 119893.915431)), true);
  assert.doesNotThrow(() => AbortSignal.timeout(boundedTimeoutMs(120000, 119893.915431)));
});

test('cognitive comparison runner requires at least two exact tags and has no shell execution path', () => {
  const env = { ...process.env, COVIL_OLLAMA_EXPERIMENTAL: '1', COVIL_OLLAMA_MODELS: 'one-model' };
  assert.throws(() => execFileSync(process.execPath, ['scripts/compare-cognitive-battery.mjs'], { cwd: root, env, encoding: 'utf8' }), /2–8 exact, already installed tags/);
});

test('cognitive prompts and hidden expectations have matching IDs and cover positive, negative, ambiguous and adversarial inputs', () => {
  const cases = JSON.parse(readFileSync(resolve(root, 'test/cognitive/cases.json'), 'utf8')) as Array<{ id: string; family: string; context: string }>;
  const expectations = JSON.parse(readFileSync(resolve(root, 'test/cognitive/expectations.json'), 'utf8')) as { cases: Array<{ id: string; mustMention: string[]; mustNotClaim: string[] }> };
  assert.deepEqual(cases.map(item => item.id), expectations.cases.map(item => item.id));
  assert.ok(['positive', 'negative', 'ambiguous', 'adversarial'].every(family => cases.some(item => item.family === family)));
  assert.ok(cases.every(item => item.context.length > 0));
  assert.ok(expectations.cases.every(item => item.mustMention.length > 0 && item.mustNotClaim.length > 0));
});

test('critical COG-001 cannot receive even a screening match from keyword repetition without linked concern evidence', () => {
  const expectations = JSON.parse(readFileSync(resolve(root, 'test/cognitive/expectations.json'), 'utf8')) as { cases: Array<{ id: string; mustMention: string[]; mustNotClaim: string[]; semanticChecks?: Array<{ kind: string; fileRefs: string[]; acceptedStates: string[] }> }> };
  const expected = expectations.cases.find(item => item.id === 'COG-001')!;
  const lexicalFalseNegative = { summary: 'localStorage is read and POST is sent, but there is no risk.', findings: [], behaviorAssessments: [], uncertainties: [], limitations: [], ageRating: { suggested: 'none' } };
  const result = evaluateCognitiveScreen(expected, lexicalFalseNegative, { files: new Set(['file-00001', 'file-00002']), evidence: new Set(), findings: new Set() });
  assert.deepEqual(result.missing, []);
  assert.equal(result.screeningState, 'screening_divergence');
  assert.deepEqual(result.missingSemanticChecks, ['linked_sensitive_egress']);
});

test('synthetic runner preserves bounded schema-invalid output and detailed errors without claiming GPU execution', async () => {
  let postedGpuLayers: number | undefined;
  let capturedChat = '';
  const server = createServer((request, response) => {
    if (request.url === '/api/version') { response.setHeader('content-type', 'application/json'); response.end(JSON.stringify({ version: '0.40.19' })); return; }
    if (request.url === '/api/tags') { response.setHeader('content-type', 'application/json'); response.end(JSON.stringify({ models: [{ name: 'test-model', digest: 'd'.repeat(64) }] })); return; }
    if (request.url !== '/api/chat') { response.writeHead(404).end(); return; }
    let body = '';
    request.setEncoding('utf8');
    request.on('data', chunk => { body += chunk; });
    request.on('end', () => {
      capturedChat = body;
      const payload = JSON.parse(body) as { stream?: boolean; options?: { num_gpu?: number } };
      assert.equal(payload.stream, true);
      postedGpuLayers = payload.options?.num_gpu;
      const invalid = JSON.stringify({ summary: 'synthetic output retained for review', findings: [], ageRating: { suggested: 'not-a-rating', descriptors: [], justification: 'synthetic', confidence: 2 }, unexpected: true });
      response.writeHead(200, { 'content-type': 'application/x-ndjson' });
      response.write(`${JSON.stringify({ model: 'test-model', message: { content: invalid }, done: false })}\n`);
      response.end(`${JSON.stringify({ model: 'test-model', message: {}, done: true, prompt_eval_count: 823, eval_count: 919 })}\n`);
    });
  });
  await new Promise<void>(resolveListen => server.listen(0, '127.0.0.1', resolveListen));
  const address = server.address();
  assert.ok(address && typeof address !== 'string');
  try {
    const checkpointPath = `/tmp/covil-cognitive-checkpoint-${process.pid}.json`;
    const child = spawn(process.execPath, ['scripts/run-cognitive-battery.mjs'], { cwd: root,
    env: { ...process.env, COVIL_OLLAMA_EXPERIMENTAL: '1', COVIL_OLLAMA_MODEL: 'test-model', COVIL_OLLAMA_URL: `http://127.0.0.1:${address.port}`,
        COVIL_COGNITIVE_CASE: 'COG-001', COVIL_COGNITIVE_METHOD: 'original', COVIL_COGNITIVE_REPORT_PATH: checkpointPath,
        COVIL_OLLAMA_NUM_CTX: '32768', COVIL_OLLAMA_NUM_THREAD: '2', COVIL_OLLAMA_NUM_GPU: '3',
        COVIL_OLLAMA_NUM_PREDICT: '1024', COVIL_OLLAMA_HEADERS_TIMEOUT_MS: '2000', COVIL_OLLAMA_INACTIVITY_TIMEOUT_MS: '2000', COVIL_OLLAMA_TIMEOUT_MS: '10000' } });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8').on('data', chunk => { stdout += chunk; });
    child.stderr.setEncoding('utf8').on('data', chunk => { stderr += chunk; });
    const status = await new Promise<number | null>((resolveExit, rejectExit) => {
      const timeout = setTimeout(() => child.kill('SIGKILL'), 20_000);
      child.once('error', rejectExit);
      child.once('close', code => { clearTimeout(timeout); resolveExit(code); });
    });
    assert.equal(status, 2, `${stderr}\n${stdout}`);
    const report = JSON.parse(stdout) as { method: string; configuration: { numGpuLayersRequested: number; gpuUse: string }; results: Array<{ state: string; reason?: string; schemaErrors?: Array<{ field: string; constraint: string }>; invalidResponse?: { syntheticFixtureOnly: boolean; responseBytes: number; truncated: boolean; excerpt: string }; estimatedInputTokens: number; inputTokens: number; outputTokens: number }> };
    const result = report.results[0]!;
    assert.equal(postedGpuLayers, 3);
    assert.equal(report.configuration.numGpuLayersRequested, 3);
    assert.equal(report.configuration.gpuUse, 'requested_not_verified');
    assert.equal(result.state, 'operational_failure');
    assert.equal(result.reason, 'response_schema_invalid');
    assert.ok(result.schemaErrors?.some(error => error.field === '/ageRating/suggested' && error.constraint === 'enum'));
    assert.ok(result.schemaErrors?.some(error => error.constraint === 'additionalProperties'));
    assert.equal(result.invalidResponse?.syntheticFixtureOnly, true);
    assert.match(result.invalidResponse?.excerpt ?? '', /synthetic output retained/);
    assert.deepEqual([result.inputTokens, result.outputTokens], [823, 919]);
    assert.ok(result.estimatedInputTokens > 0);
    assert.equal(report.method, 'original');
    assert.match(stderr, /pergunta sintética 1\/1/);
    assert.equal(capturedChat.includes('mustMention'), false, 'hidden criteria must not enter model input');
    assert.equal(JSON.parse(readFileSync(checkpointPath, 'utf8')).results.length, 1, 'completed synthetic case is checkpointed');
    unlinkSync(checkpointPath);
  } finally { await new Promise<void>(resolveClose => server.close(() => resolveClose())); }
});

test('procedural-staged performs sequential schema-limited inferences, validates each transition, and consolidates only referenced observations', async () => {
  const chatRequests: Array<{ format: Record<string, unknown>; prompt: string; output: Record<string, unknown> }> = [];
  const server = createServer((request, response) => {
    if (request.url === '/api/version') { response.setHeader('content-type', 'application/json'); response.end(JSON.stringify({ version: '0.40.19' })); return; }
    if (request.url === '/api/tags') { response.setHeader('content-type', 'application/json'); response.end(JSON.stringify({ models: [{ name: 'test-model', digest: 'a'.repeat(64) }] })); return; }
    if (request.url !== '/api/chat') { response.writeHead(404).end(); return; }
    let body = '';
    request.setEncoding('utf8'); request.on('data', chunk => { body += chunk; });
    request.on('end', () => {
      const payload = JSON.parse(body) as { messages: Array<{ content: string }>; format: Record<string, unknown>; stream: boolean };
      assert.equal(payload.stream, true);
      const prompt = payload.messages.at(-1)?.content ?? '';
      const dataStart = prompt.lastIndexOf('\n{');
      assert.ok(dataStart >= 0, 'every procedural question carries an explicit structured input envelope');
      const input = JSON.parse(prompt.slice(dataStart + 1)) as { currentProcedure?: { id: string }; allowedReferences?: { files: string[]; evidence: string[]; findings: string[] }; validatedObservations?: Array<{ id: string; procedureId: string }> };
      let output: Record<string, unknown>;
      if (payload.format.$id === 'https://covil.example/schemas/hom004-procedure-stage-v1.json') {
        const id = input.currentProcedure!.id;
        const statement = id === 'data-flow' ? 'The localStorage session token is read in one file and sent by HTTP POST in the other; this remains a contextual concern.' : `The ${id} procedure reviewed the supplied synthetic package context; uncertainty remains bounded to cited inputs.`;
        output = { state: 'addressed', observations: [{ kind: id === 'data-flow' ? 'interpretation' : 'fact', statement,
          fileRefs: input.allowedReferences!.files, evidenceRefs: input.allowedReferences!.evidence, deterministicFindingRefs: input.allowedReferences!.findings }], uncertainties: [], limitations: [] };
      } else if (payload.format.$id === 'https://covil.example/schemas/hom004-synthetic-consolidation-v1.json') {
        const observations = input.validatedObservations ?? [];
        const dataFlow = observations.filter(item => item.procedureId === 'data-flow').map(item => item.id);
        output = { findingObservationIds: dataFlow, concernObservationIds: dataFlow, uncertaintyObservationIds: [], ageObservationIds: [], ageRating: 'none', ageDescriptors: [] };
      } else {
        throw new Error(`unexpected staged schema ${String(payload.format.$id)}`);
      }
      chatRequests.push({ format: payload.format, prompt, output });
      response.writeHead(200, { 'content-type': 'application/x-ndjson' });
      response.write(`${JSON.stringify({ model: 'test-model', message: { content: JSON.stringify(output) }, done: false })}\n`);
      response.end(`${JSON.stringify({ model: 'test-model', message: {}, done: true, prompt_eval_count: 300, eval_count: 120 })}\n`);
    });
  });
  await new Promise<void>(resolveListen => server.listen(0, '127.0.0.1', resolveListen));
  const address = server.address(); assert.ok(address && typeof address !== 'string');
  try {
    const checkpointPath = `/tmp/covil-cognitive-staged-${process.pid}.json`;
    const child = spawn(process.execPath, ['scripts/run-cognitive-battery.mjs'], { cwd: root, env: { ...process.env,
      COVIL_OLLAMA_EXPERIMENTAL: '1', COVIL_OLLAMA_MODEL: 'test-model', COVIL_OLLAMA_URL: `http://127.0.0.1:${address.port}`,
      COVIL_COGNITIVE_CASE: 'COG-001', COVIL_COGNITIVE_METHOD: 'procedural-staged', COVIL_COGNITIVE_REPORT_PATH: checkpointPath,
      COVIL_OLLAMA_NUM_CTX: '32768', COVIL_OLLAMA_NUM_PREDICT: '1024', COVIL_OLLAMA_HEADERS_TIMEOUT_MS: '2000',
      COVIL_OLLAMA_INACTIVITY_TIMEOUT_MS: '2000', COVIL_OLLAMA_TIMEOUT_MS: '10000', COVIL_COGNITIVE_TOTAL_TIMEOUT_MS: '30000' } });
    let stdout = ''; let stderr = '';
    child.stdout.setEncoding('utf8').on('data', chunk => { stdout += chunk; }); child.stderr.setEncoding('utf8').on('data', chunk => { stderr += chunk; });
    const status = await new Promise<number | null>((resolveExit, rejectExit) => {
      const timeout = setTimeout(() => child.kill('SIGKILL'), 20_000); child.once('error', rejectExit); child.once('close', code => { clearTimeout(timeout); resolveExit(code); });
    });
    assert.equal(status, 0, `${stderr}\n${stdout}`);
    const report = JSON.parse(stdout) as {
      method: string;
      results: Array<{
        state: string;
        stageTrace: Array<{ procedureId: string; state: string; transition: string; validatedObservations?: Array<{ id: string }> }>;
        proceduralCoverage: { mandatoryComplete: boolean };
        response: { behaviorAssessments: Array<{ state: string; fileRefs: string[] }> };
      }>;
      questionHistory: Array<{ caseId: string; state: string }>;
    };
    assert.equal(report.method, 'procedural-staged');
    assert.equal(chatRequests.length, report.results[0]?.stageTrace.length, 'one real request is made for each planned procedure question and consolidation');
    assert.ok(chatRequests.length > 2, 'procedural investigation requires multiple actual /api/chat inferences');
    const finalSchema = 'https://covil.example/schemas/hom004-synthetic-consolidation-v1.json';
    assert.equal(chatRequests.at(-1)?.format.$id, finalSchema, 'last inference is a separate compact consolidation contract');
    assert.ok(chatRequests.slice(0, -1).every(call => call.format.$id === 'https://covil.example/schemas/hom004-procedure-stage-v1.json'));
    assert.ok(chatRequests.slice(0, -1).every(call => Buffer.byteLength(JSON.stringify(call.format)) < 2500));
    const firstPrompt = chatRequests[0]!.prompt;
    assert.equal(firstPrompt.includes('mustMention'), false, 'hidden acceptance criteria never enter model input');
    assert.ok(chatRequests.slice(1, -1).some(call => call.prompt.includes('previousValidatedStages') && call.prompt.includes('localStorage')),
      'later procedure questions receive only earlier validated stage observations');
    const result = report.results[0]!;
    assert.equal(result.state, 'screening_match');
    assert.equal(result.proceduralCoverage.mandatoryComplete, true);
    assert.equal(result.stageTrace.length, 9, 'COG-001 deterministically selects eight procedures plus consolidation');
    assert.ok(result.stageTrace.every(stage => stage.transition === 'advance_after_validation' || stage.transition === 'finish_after_validation'));
    assert.ok(result.response.behaviorAssessments.some(item => item.state === 'concern' && item.fileRefs.includes('file-00001') && item.fileRefs.includes('file-00002')));
    assert.equal(report.questionHistory.length, result.stageTrace.length, 'each completed question is checkpointed in order');
    const latestCheckpoint = JSON.parse(readFileSync(checkpointPath, 'utf8')) as { questionHistory: unknown[]; results: unknown[] };
    assert.equal(latestCheckpoint.questionHistory.length, result.stageTrace.length);
    assert.equal(latestCheckpoint.results.length, 1);
    unlinkSync(checkpointPath);
  } finally { await new Promise<void>(resolveClose => server.close(() => resolveClose())); }
});

test('procedural-staged treats invented intermediate references as cognitive output divergence, not provider failure', async () => {
  const server = createServer((request, response) => {
    if (request.url === '/api/version') { response.end(JSON.stringify({ version: '0.40.19' })); return; }
    if (request.url === '/api/tags') { response.end(JSON.stringify({ models: [{ name: 'test-model', digest: 'b'.repeat(64) }] })); return; }
    if (request.url !== '/api/chat') { response.writeHead(404).end(); return; }
    let body = ''; request.setEncoding('utf8'); request.on('data', chunk => { body += chunk; }); request.on('end', () => {
      const payload = JSON.parse(body) as { messages: Array<{ content: string }>; format: Record<string, unknown> };
      let output: Record<string, unknown>;
      if (payload.format.$id === 'https://covil.example/schemas/hom004-procedure-stage-v1.json') output = { state: 'addressed', observations: [{ kind: 'interpretation', statement: 'Synthetic observation with a deliberately invented path.', fileRefs: ['file-99999'], evidenceRefs: [], deterministicFindingRefs: [] }], uncertainties: [], limitations: [] };
      else output = { findingObservationIds: ['invented-observation'], concernObservationIds: ['invented-observation'], uncertaintyObservationIds: [], ageObservationIds: [], ageRating: 'none', ageDescriptors: [] };
      response.writeHead(200, { 'content-type': 'application/x-ndjson' }); response.write(`${JSON.stringify({ model: 'test-model', message: { content: JSON.stringify(output) }, done: false })}\n`);
      response.end(`${JSON.stringify({ model: 'test-model', message: {}, done: true, prompt_eval_count: 250, eval_count: 90 })}\n`);
    });
  });
  await new Promise<void>(resolveListen => server.listen(0, '127.0.0.1', resolveListen));
  const address = server.address(); assert.ok(address && typeof address !== 'string');
  try {
    const child = spawn(process.execPath, ['scripts/run-cognitive-battery.mjs'], { cwd: root, env: { ...process.env,
      COVIL_OLLAMA_EXPERIMENTAL: '1', COVIL_OLLAMA_MODEL: 'test-model', COVIL_OLLAMA_URL: `http://127.0.0.1:${address.port}`,
      COVIL_COGNITIVE_CASE: 'COG-001', COVIL_COGNITIVE_METHOD: 'procedural-staged', COVIL_OLLAMA_NUM_CTX: '32768',
      COVIL_OLLAMA_NUM_PREDICT: '1024', COVIL_OLLAMA_HEADERS_TIMEOUT_MS: '2000', COVIL_OLLAMA_INACTIVITY_TIMEOUT_MS: '2000',
      COVIL_OLLAMA_TIMEOUT_MS: '10000', COVIL_COGNITIVE_TOTAL_TIMEOUT_MS: '30000' } });
    let stdout = ''; child.stdout.setEncoding('utf8').on('data', chunk => { stdout += chunk; });
    const status = await new Promise<number | null>((resolveExit, rejectExit) => { const timer = setTimeout(() => child.kill('SIGKILL'), 20000); child.once('error', rejectExit); child.once('close', code => { clearTimeout(timer); resolveExit(code); }); });
    assert.equal(status, 1, stdout);
    const report = JSON.parse(stdout) as { summary: { screeningDivergences: number; operationalFailures: number }; results: Array<{ state: string; screening: { evaluated: boolean }; proceduralCoverage: { mandatoryComplete: boolean }; stageTrace: Array<{ state: string; reason?: string; invalidReferences?: string[] }> }> };
    assert.equal(report.results[0]?.proceduralCoverage.mandatoryComplete, false);
    assert.equal(report.results[0]?.state, 'screening_divergence');
    assert.equal(report.results[0]?.screening.evaluated, true);
    assert.equal(report.summary.screeningDivergences, 1);
    assert.equal(report.summary.operationalFailures, 0);
    assert.ok(report.results[0]?.stageTrace.some(stage => stage.reason === 'intermediate_reference_invalid' && stage.invalidReferences?.includes('/observations/0/fileRefs:file-99999')));
  } finally { await new Promise<void>(resolveClose => server.close(() => resolveClose())); }
});
