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
        COVIL_COGNITIVE_CASE: 'COG-001', COVIL_COGNITIVE_METHOD: 'procedural-staged', COVIL_COGNITIVE_REPORT_PATH: checkpointPath,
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
    assert.equal(report.method, 'procedural-staged');
    assert.match(stderr, /procedimento .*network-access/);
    assert.match(stderr, /pergunta sintética 1\/1/);
    assert.equal(capturedChat.includes('mustMention'), false, 'hidden criteria must not enter model input');
    assert.equal(JSON.parse(readFileSync(checkpointPath, 'utf8')).results.length, 1, 'completed synthetic case is checkpointed');
    unlinkSync(checkpointPath);
  } finally { await new Promise<void>(resolveClose => server.close(() => resolveClose())); }
});
