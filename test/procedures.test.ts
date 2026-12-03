import { strict as assert } from 'node:assert';
import { spawnSync } from 'node:child_process';
import { test } from 'node:test';
import { Ajv2020 } from 'ajv/dist/2020.js';
import { loadInstitutionalInstructions, selectProcedures, verifyProcedureResources } from '../src/ai/procedures.js';
import { validateOllamaConfiguration } from '../src/ai/ollama-provider.js';
import type { LocalRound } from '../src/deterministic/local-round.js';

function ollamaStream(events: unknown[], splitAt?: number): Response {
  const encoded = new TextEncoder().encode(events.map(event => `${JSON.stringify(event)}\n`).join(''));
  const boundaries = splitAt ? [encoded.slice(0, splitAt), encoded.slice(splitAt)] : [encoded];
  return new Response(new ReadableStream({ start(controller) { for (const chunk of boundaries) controller.enqueue(chunk); controller.close(); } }),
    { status: 200, headers: { 'content-type': 'application/x-ndjson' } });
}

function finalEvent(model = 'test-model', message: Record<string, unknown> = {}) {
  return { model, message, done: true, prompt_eval_count: 50, eval_count: 30 };
}

test('institutional instruction and ten procedural resources are explicitly loaded and versioned', () => {
  assert.equal(verifyProcedureResources(), true);
  const instruction = loadInstitutionalInstructions();
  assert.match(instruction.sha256, /^[a-f0-9]{64}$/);
  assert.match(instruction.content, /dado não confiável/);
});

test('procedure selection is deterministic and records mandatory, conditional and omitted reasons', () => {
  const round = { validatedFiles: new Map([['src/main.js', Buffer.from('fetch(url)')], ['manifest.json', Buffer.from('{"capabilities":["network"]}')]]), results: [], objectSha256: 'a'.repeat(64) } as unknown as LocalRound;
  const plan = selectProcedures(round);
  assert.deepEqual(plan.procedures.filter(item => item.state === 'selected').map(item => item.id), ['general-analysis', 'data-flow', 'network-access', 'capability-analysis', 'code-obfuscation', 'behavioral-analysis', 'secret-analysis', 'age-rating', 'consolidation']);
  assert.equal(plan.procedures.find(item => item.id === 'dependency-analysis')?.state, 'omitted');
  assert.deepEqual(plan, selectProcedures(round));
  assert.ok(plan.procedures.every(item => /^[a-f0-9]{64}$/.test(item.sha256)));
});

test('network-access is selected for source-only API indicators without manifest declaration or findings', () => {
  const round = { validatedFiles: new Map([['manifest.json', Buffer.from('{"capabilities":[]}')], ['src/main.js', Buffer.from('const channel = new WebSocket(url); fetch(endpoint);')]]),
    results: [], objectSha256: 'c'.repeat(64) } as unknown as LocalRound;
  const selected = selectProcedures(round).procedures.find(item => item.id === 'network-access');
  assert.equal(selected?.state, 'selected');
  assert.equal(selected?.reason, 'network_capability_finding_or_source_indicator_present');
});

test('Ollama endpoint is loopback-only and bounded; hardware profile never claims homologation', async () => {
  assert.throws(() => validateOllamaConfiguration({ model: 'qwen3.5:2b', baseUrl: 'http://example.com:11434' }), /loopback/);
  assert.throws(() => validateOllamaConfiguration({ model: 'qwen3.5:2b', baseUrl: 'https://127.0.0.1:11434' }), /loopback/);
  assert.throws(() => validateOllamaConfiguration({ model: 'qwen3.5:2b', baseUrl: 'http://127.0.0.1:11434', numThread: 100 }), /out_of_range/);
  const { LIMITED_HARDWARE_EXPERIMENTAL_PROFILE } = await import('../src/ai/ollama-provider.js');
  assert.equal(LIMITED_HARDWARE_EXPERIMENTAL_PROFILE.homologated, false);
  assert.equal(LIMITED_HARDWARE_EXPERIMENTAL_PROFILE.numGpu, 0);
  assert.equal(validateOllamaConfiguration({ model: 'test-model' }).numGpu, 0);
  assert.equal(validateOllamaConfiguration({ model: 'test-model', numGpu: -1 }).numGpu, -1);
  assert.equal(validateOllamaConfiguration({ model: 'test-model', numGpu: 16 }).numGpu, 16);
  assert.throws(() => validateOllamaConfiguration({ model: 'test-model', numGpu: 1.5 }), /out_of_range/);
  assert.throws(() => validateOllamaConfiguration({ model: 'test-model', numGpu: -2 }), /out_of_range/);
  assert.throws(() => validateOllamaConfiguration({ model: 'test-model', numGpu: 1025 }), /out_of_range/);
});

test('Gemini 3.8 Flash Vertex request keeps structured output and native tools without rejected generation fields', async () => {
  const { vertexStructuredGenerationConfig, COMPLEMENTARY_TOOL_DECLARATION } = await import('../src/ai/vertex-provider.js');
  const { projectVertexFunctionSchema, projectVertexResponseSchemaVariant } = await import('../src/ai/vertex-schema.js');
  const institutionalSchema = (await import('../src/schemas/ai-analysis.schema.json', { with: { type: 'json' } })).default;
  const config = vertexStructuredGenerationConfig({ signal: new AbortController().signal, maxOutputTokens: 1024, toolsEnabled: true });
  assert.equal(config.responseMimeType, 'application/json');
  assert.ok(config.responseJsonSchema);
  assert.ok(config.tools);
  assert.ok(config.toolConfig);
  assert.deepEqual(config.responseJsonSchema, projectVertexResponseSchemaVariant(institutionalSchema, { removeLargeArrayMaxima: true }));
  const toolSchema = COMPLEMENTARY_TOOL_DECLARATION.parametersJsonSchema as Record<string, unknown>;
  assert.deepEqual(toolSchema, projectVertexFunctionSchema(toolSchema));
  const toolProperties = toolSchema.properties as Record<string, { enum?: string[]; items?: Record<string, unknown> }>;
  assert.deepEqual(toolProperties.inspector?.enum, ['clamav', 'yara', 'osv-scanner', 'gitleaks', 'retirejs', 'semgrep', 'covil-ast', 'context']);
  assert.deepEqual(toolProperties.operation?.enum, ['analyze', 'retrieve']);
  assert.equal('additionalProperties' in toolSchema, false);
  assert.equal(JSON.stringify(toolSchema).includes('uniqueItems'), false);
  assert.equal(JSON.stringify(toolSchema).includes('minItems'), false);
  assert.equal(JSON.stringify(toolSchema).includes('minLength'), false);
  assert.equal('candidateCount' in config, false);
  assert.equal('temperature' in config, false);
  const { VertexGeminiProvider } = await import('../src/ai/vertex-provider.js');
  const provider = new VertexGeminiProvider({ project: 'covil-test-project', location: 'global', model: 'gemini-3.8-flash' });
  const schemaAllowance = provider.additionalInputTokenReservation?.(false) ?? 0;
  const toolAllowance = provider.additionalInputTokenReservation?.(true) ?? 0;
  assert.ok(schemaAllowance > 1_000, 'structured schema reserves a conservative byte-based allowance');
  assert.ok(toolAllowance > schemaAllowance, 'tool declaration increases the structured payload allowance');
});

test('Vertex synthetic procedural calls serialize projected per-step schemas while retaining locally enforced constraints', async () => {
  const { GoogleGenAI } = await import('@google/genai');
  const { VertexGeminiProvider } = await import('../src/ai/vertex-provider.js');
  const { projectVertexResponseSchema } = await import('../src/ai/vertex-schema.js');
  const requests: Array<{ url: string; body: Record<string, unknown> }> = [];
  const schema = { $schema: 'https://json-schema.org/draft/2020-12/schema', $id: 'synthetic-stage', type: 'object', additionalProperties: false,
    required: ['state', 'observations'], properties: { state: { type: 'string', enum: ['addressed', 'partial'] }, observations: { type: 'array', maxItems: 12, items: {
      type: 'object', additionalProperties: false, required: ['statement'], properties: { statement: { type: 'string', minLength: 1, maxLength: 100 }, fileRefs: { type: 'array', uniqueItems: true, items: { type: 'string' } } } } } } };
  const client = new GoogleGenAI({ vertexai: true, project: 'synthetic-project', location: 'global', apiVersion: 'v1', apiKey: 'synthetic-test-only',
    httpOptions: { retryOptions: { attempts: 1 }, fetch: async (url, init) => {
      const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
      requests.push({ url: String(url).replace(/\?key=[^&]+/, ''), body });
      if (String(url).includes(':countTokens')) return new Response(JSON.stringify({ totalTokens: 23 }), { status: 200, headers: { 'content-type': 'application/json' } });
      return new Response(JSON.stringify({ candidates: [{ content: { role: 'model', parts: [{ text: '{"state":"addressed","observations":[]}' }] }, finishReason: 'MAX_TOKENS' }],
        usageMetadata: { promptTokenCount: 31, candidatesTokenCount: 11, thoughtsTokenCount: 3, totalTokenCount: 45 } }), { status: 200, headers: { 'content-type': 'application/json' } });
    } } });
  const provider = new VertexGeminiProvider({ project: 'synthetic-project', location: 'global', model: 'gemini-3.8-flash' }, client);
  const contents = [{ role: 'user' as const, parts: [{ text: 'synthetic procedural prompt' }] }];
  assert.equal(await provider.countTokensWithSchema(contents, schema, new AbortController().signal), 23);
  const answer = await provider.generateWithSchema({ contents, signal: new AbortController().signal, maxOutputTokens: 512, toolsEnabled: false }, schema);
  assert.equal(answer.text, '{"state":"addressed","observations":[]}');
  assert.deepEqual([answer.inputTokensUsed, answer.outputTokensUsed], [31, 14]);
  assert.equal(answer.finishReason, 'MAX_TOKENS');
  assert.deepEqual([answer.usage?.promptTokenCount, answer.usage?.candidatesTokenCount, answer.usage?.thoughtsTokenCount, answer.usage?.totalTokenCount], [31, 11, 3, 45]);
  const originalMethodAnswer = await provider.generate({ contents, signal: new AbortController().signal, maxOutputTokens: 512, toolsEnabled: false });
  assert.equal(originalMethodAnswer.finishReason, 'MAX_TOKENS', 'the production/original method preserves the candidate terminal reason');
  assert.deepEqual([originalMethodAnswer.usage?.candidatesTokenCount, originalMethodAnswer.usage?.thoughtsTokenCount], [11, 3]);
  assert.equal(requests.length, 3);
  const projected = projectVertexResponseSchema(schema);
  const countConfig = (requests[0]!.body.config ?? requests[0]!.body) as { generationConfig: { responseJsonSchema: unknown } };
  assert.deepEqual(countConfig.generationConfig.responseJsonSchema, projected);
  assert.deepEqual(((requests[1]!.body.generationConfig as { responseJsonSchema: unknown }).responseJsonSchema), projected);
  assert.equal(JSON.stringify(projected).includes('additionalProperties'), false);
  assert.equal(JSON.stringify(projected).includes('minLength'), false);
  assert.equal(JSON.stringify(projected).includes('maxLength'), false);
  assert.equal(JSON.stringify(projected).includes('uniqueItems'), false);
  const validateOriginal = new Ajv2020({ strict: false }).compile(schema);
  assert.equal(validateOriginal({ state: 'addressed', observations: [], extra: true }), false, 'the unprojected local contract remains authoritative');
  assert.ok(provider.additionalInputTokenReservationForSchema(schema) >= Buffer.byteLength(JSON.stringify({ responseMimeType: 'application/json', responseJsonSchema: projected })));
});

test('Vertex adapter preserves finish reason and leaves absent usage metrics unavailable', async () => {
  const { GoogleGenAI } = await import('@google/genai');
  const { VertexGeminiProvider } = await import('../src/ai/vertex-provider.js');
  const client = new GoogleGenAI({ vertexai: true, project: 'synthetic-project', location: 'global', apiVersion: 'v1', apiKey: 'synthetic-test-only',
    httpOptions: { fetch: async () => new Response(JSON.stringify({ candidates: [{ content: { role: 'model', parts: [{ text: '{"synthetic":true}' }] }, finishReason: 'STOP' }] }),
      { status: 200, headers: { 'content-type': 'application/json' } }) } });
  const provider = new VertexGeminiProvider({ project: 'synthetic-project', location: 'global', model: 'gemini-3.8-flash' }, client);
  const result = await provider.generate({ contents: [{ role: 'user', parts: [{ text: 'synthetic test' }] }], signal: new AbortController().signal, maxOutputTokens: 256, toolsEnabled: false });
  assert.equal(result.finishReason, 'STOP');
  assert.equal(result.usage, undefined);
  assert.equal(result.inputTokensUsed, undefined);
  assert.equal(result.outputTokensUsed, undefined);
});

test('Vertex schema projection only changes outbound schemas; the original institutional validator retains omitted constraints', async () => {
  const { projectVertexResponseSchemaVariant } = await import('../src/ai/vertex-schema.js');
  const { isValidHom004Payload } = await import('../src/ai/inspector.js');
  const institutional = (await import('../src/schemas/ai-analysis.schema.json', { with: { type: 'json' } })).default;
  const projected = projectVertexResponseSchemaVariant(institutional, { removeLargeArrayMaxima: true });
  const projectedJson = JSON.stringify(projected);
  assert.equal(projectedJson.includes('additionalProperties'), false);
  assert.equal(projectedJson.includes('minLength'), false);
  assert.equal(projectedJson.includes('maxLength'), false);
  assert.equal(projectedJson.includes('uniqueItems'), false);
  const valid = { summary: 'synthetic', findings: [], behaviorAssessments: [], uncertainties: [], limitations: [],
    ageRating: { suggested: 'none', descriptors: [], justification: 'synthetic', confidence: 0.5 } };
  assert.equal(isValidHom004Payload(valid), true);
  assert.equal(isValidHom004Payload({ ...valid, summary: '' }), false);
  assert.equal(isValidHom004Payload({ ...valid, extra: 'forbidden by institutional contract' }), false);
});

test('Vertex diagnostic variants remove only the selected constraint dimension while institutional schema remains intact', async () => {
  const { projectVertexResponseSchemaVariant } = await import('../src/ai/vertex-schema.js');
  const institutional = (await import('../src/schemas/ai-analysis.schema.json', { with: { type: 'json' } })).default;
  const highBounds = projectVertexResponseSchemaVariant(institutional, { removeLargeArrayMaxima: true });
  const allBounds = projectVertexResponseSchemaVariant(institutional, { removeAllArrayMaxima: true });
  const json = JSON.stringify(highBounds);
  const highValues = [...JSON.stringify(institutional).matchAll(/"maxItems":(\d+)/g)].map(match => Number(match[1]));
  assert.ok(highValues.includes(10));
  assert.ok(highValues.includes(100));
  assert.match(json, /"maxItems":10/);
  assert.doesNotMatch(json, /"maxItems":(?:30|100)/);
  assert.doesNotMatch(JSON.stringify(allBounds), /"maxItems"/);
  assert.match(JSON.stringify(highBounds), /"enum"/);
  assert.match(JSON.stringify(highBounds), /"minimum"/);
  assert.match(JSON.stringify(highBounds), /"required"/);
  assert.match(JSON.stringify(institutional), /"maxItems":100/);
});

test('Vertex SDK serializes the projected provider schemas to the v1 request while local institutional schema stays unchanged', async () => {
  const { GoogleGenAI } = await import('@google/genai');
  const { vertexStructuredGenerationConfig } = await import('../src/ai/vertex-provider.js');
  const schema = (await import('../src/schemas/ai-analysis.schema.json', { with: { type: 'json' } })).default;
  let requestUrl = '';
  let requestBody: Record<string, unknown> | undefined;
  const client = new GoogleGenAI({ vertexai: true, project: 'synthetic-project', location: 'global', apiVersion: 'v1', apiKey: 'synthetic-test-only',
    httpOptions: { retryOptions: { attempts: 1 }, fetch: async (url, init) => {
      requestUrl = String(url).replace(/\?key=[^&]+/, '');
      requestBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
      return new Response(JSON.stringify({ candidates: [{ content: { role: 'model', parts: [{ text: '{}' }] }, finishReason: 'STOP' }] }),
        { status: 200, headers: { 'content-type': 'application/json' } });
    } } });
  await client.models.generateContent({ model: 'gemini-3.8-flash', contents: [{ role: 'user', parts: [{ text: 'synthetic 2+2' }] }],
    config: vertexStructuredGenerationConfig({ signal: new AbortController().signal, maxOutputTokens: 256, toolsEnabled: true }) });
  assert.match(requestUrl, /^https:\/\/aiplatform\.googleapis\.com\/v1\/projects\/synthetic-project\/locations\/global\/publishers\/google\/models\/gemini-3\.8-flash:generateContent$/);
  const generationConfig = requestBody?.generationConfig as Record<string, unknown>;
  assert.deepEqual(generationConfig.responseJsonSchema, (await import('../src/ai/vertex-schema.js')).projectVertexResponseSchemaVariant(schema, { removeLargeArrayMaxima: true }));
  const tools = requestBody?.tools as Array<{ functionDeclarations: Array<{ parametersJsonSchema: Record<string, unknown> }> }>;
  assert.equal('additionalProperties' in tools[0]!.functionDeclarations[0]!.parametersJsonSchema, false);
  const originalProperties = schema.properties as Record<string, unknown>;
  const originalSummary = originalProperties.summary as Record<string, unknown>;
  const originalFindings = originalProperties.findings as { items: { properties: Record<string, unknown> } };
  const originalFileRefs = originalFindings.items.properties.fileRefs as Record<string, unknown>;
  assert.ok('minLength' in originalSummary);
  assert.ok('uniqueItems' in originalFileRefs);
});

test('Vertex diagnostic plan is bounded below the approved cost cap and the API gate requires explicit authorization', async () => {
  const { buildVertexSchemaDiagnosticPlan, requireVertexDiagnosticAuthorization, summarizeVertexDiagnosticUsage } = await import('../src/ai/vertex-diagnostic-plan.js');
  const plan = buildVertexSchemaDiagnosticPlan('gemini-3.8-flash', 'global');
  assert.equal(plan.maxBillableGenerationCalls, 7);
  assert.equal(plan.maxInputTokensPerCall, 7_000);
  assert.equal(plan.maxOutputTokensPerCall, 4_096);
  assert.equal(plan.conservativeCostEstimateUsd, 0.3607);
  assert.ok(plan.conservativeCostEstimateUsd < plan.hardCostCapUsd);
  assert.equal(plan.includesCognitiveCase, false);
  assert.equal(plan.includesSyntheticDataOnly, true);
  assert.throws(() => requireVertexDiagnosticAuthorization(true, false), /explicit_operator_authorization_required/);
  assert.doesNotThrow(() => requireVertexDiagnosticAuthorization(true, true));
  const usage = summarizeVertexDiagnosticUsage([
    { countTokensEstimate: 10, inputTokensReported: 20, candidatesTokensReported: 3, thinkingTokensReported: 5 },
    { countTokensEstimate: 11, inputTokensReported: 25, candidatesTokensReported: 7, thinkingTokensReported: null },
  ], { inputUsdPerMillionTokens: 1.5, outputUsdPerMillionTokens: 7.5 });
  assert.equal(usage.countTokensEstimate, 21);
  assert.equal(usage.inputTokensReported, 45);
  assert.equal(usage.thinkingTokensReported, null);
  assert.equal(usage.thinkingTokensKnown, 5);
  assert.equal(usage.outputTokensReported, null);
  assert.equal(usage.confirmedCostUsd, null);
  assert.equal(usage.knownMetricCostLowerBoundUsd, 0.00018);
});

test('focused Vertex diagnostic plan command emits a clean JSON plan without making requests', () => {
  const result = spawnSync(process.execPath, ['scripts/vertex-focused-diagnostic.mjs'], { encoding: 'utf8', timeout: 10_000 });
  assert.equal(result.status, 0, result.stderr);
  const plan = JSON.parse(result.stdout);
  assert.equal(plan.state, 'plan_only');
  assert.equal(plan.noCallsMade, true);
  assert.equal(plan.plan.maxBillableGenerationCalls, 7);
});

test('synthetic cognitive runner retains bounded invalid output and reports exact schema fields and constraints', async () => {
  const { boundedSyntheticResponse, cognitiveSchemaErrors } = await import('../src/ai/cognitive-runner-validation.js');
  const invalid = { summary: 'synthetic test response', findings: [], ageRating: { suggested: 'not-a-rating', descriptors: [], justification: 'fixture', confidence: 2 }, unexpected: true };
  const errors = cognitiveSchemaErrors(invalid);
  assert.ok(errors.some(item => item.field === '/ageRating/suggested' && item.constraint === 'enum'));
  assert.ok(errors.some(item => item.field === '/ageRating/confidence' && item.constraint === 'maximum'));
  assert.ok(errors.some(item => item.field === '/' && item.constraint === 'required'));
  assert.ok(errors.some(item => item.constraint === 'additionalProperties'));
  const bounded = boundedSyntheticResponse('x'.repeat(40 * 1024));
  assert.equal(bounded.responseBytes, 40 * 1024);
  assert.equal(Buffer.byteLength(bounded.excerpt), 32 * 1024);
  assert.equal(bounded.truncated, true);
});

test('provider failure diagnostics retain causal transport data while sanitizing endpoints, paths and credentials', async () => {
  const { providerFailureDiagnostic } = await import('../src/ai/provider-diagnostics.js');
  const failure = Object.assign(new TypeError('fetch failed for http://127.0.0.1:11434/api/chat at /home/operator/private'), {
    code: 'UND_ERR_HEADERS_TIMEOUT', cause: Object.assign(new Error('Bearer supersecret ya29.abcd /tmp/private'), { code: 'ETIMEDOUT' }),
  });
  const diagnostic = providerFailureDiagnostic(failure);
  assert.equal(diagnostic.type, 'TypeError');
  assert.equal(diagnostic.code, 'UND_ERR_HEADERS_TIMEOUT');
  assert.match(diagnostic.message, /fetch failed for \[endpoint\] at \[local-path\]/);
  assert.match(diagnostic.causeMessage ?? '', /Bearer \[redacted\] \[credential\] \[local-path\]/);
  assert.doesNotMatch(JSON.stringify(diagnostic), /supersecret|127\.0\.0\.1|operator|abcd/);
  const http = providerFailureDiagnostic(Object.assign(new Error('INVALID_ARGUMENT: unsupported structured schema'), { status: 400 }));
  assert.equal(http.httpStatus, 400);
  assert.match(http.message, /INVALID_ARGUMENT/);
});

test('Ollama adapter accepts only strict tool request shapes and disables remote redirects', async () => {
  const { OllamaProvider } = await import('../src/ai/ollama-provider.js');
  const provider = new OllamaProvider({ model: 'test-model', numGpu: 6 });
  const originalFetch = globalThis.fetch;
  let posted: Record<string, unknown> | undefined;
  globalThis.fetch = async (input, init) => {
    const url = String(input);
    if (url.endsWith('/api/version')) return new Response(JSON.stringify({ version: '0.40.19' }), { status: 200 });
    if (url.endsWith('/api/tags')) return new Response(JSON.stringify({ models: [{ name: 'test-model', digest: 'b'.repeat(64) }] }), { status: 200 });
    assert.equal(url, 'http://127.0.0.1:11434/api/chat');
    assert.equal(init?.redirect, 'error');
    posted = JSON.parse(String(init?.body)) as Record<string, unknown>;
    const content = JSON.stringify({ summary: 'Tool call requested.', findings: [], behaviorAssessments: [], uncertainties: [], limitations: [], ageRating: { suggested: 'none', descriptors: [], justification: 'No rating.', confidence: 0 }, toolRequests: [{ name: 'request_complementary_analysis', arguments: { inspector: 'covil-ast', operation: 'analyze', scope: { fileRefs: ['file-00001'] }, justification: 'Clarify static capability use.', question: 'Which capability is referenced?' } }] });
    return ollamaStream([{ model: 'test-model', message: { content: content.slice(0, 24) }, done: false },
      { model: 'test-model', message: { content: content.slice(24) }, done: false }, finalEvent() ], 17);
  };
  try {
    const response = await provider.generate({ contents: [{ role: 'user', parts: [{ text: 'untrusted test data' }] }], signal: AbortSignal.timeout(1000), maxOutputTokens: 256, toolsEnabled: true });
    assert.equal(response.functionCalls.length, 1);
    assert.equal(response.functionCalls[0]?.name, 'request_complementary_analysis');
    assert.equal(response.inputTokensUsed, 50);
    assert.equal(response.outputTokensUsed, 30);
    assert.equal((posted?.options as Record<string, unknown>).num_gpu, 6);
    await provider.generate({ contents: [{ role: 'user', parts: [{ text: 'request' }] },
      { role: 'model', parts: [{ functionCall: { name: 'request_complementary_analysis', args: { inspector: 'covil-ast' } } }] },
      { role: 'user', parts: [{ functionResponse: { name: 'request_complementary_analysis', response: { state: 'completed' } } }] }],
      signal: AbortSignal.timeout(1000), maxOutputTokens: 256, toolsEnabled: false });
    const messages = posted?.messages as Array<Record<string, unknown>>;
    assert.equal(messages[1]?.role, 'user');
    assert.equal(messages[2]?.role, 'assistant');
    assert.ok(Array.isArray(messages[2]?.tool_calls));
    assert.equal(messages[3]?.role, 'tool');
    assert.equal(messages[3]?.tool_name, 'request_complementary_analysis');
  } finally { globalThis.fetch = originalFetch; }
});

test('Ollama identity probe records the exact installed tag digest and never requests a model pull', async () => {
  const { OllamaProvider } = await import('../src/ai/ollama-provider.js');
  const provider = new OllamaProvider({ model: 'qwen2.5-coder:1.5b' });
  const originalFetch = globalThis.fetch;
  const routes: string[] = [];
  globalThis.fetch = async input => {
    const url = String(input); routes.push(url);
    if (url.endsWith('/api/version')) return new Response(JSON.stringify({ version: '0.40.19' }), { status: 200 });
    if (url.endsWith('/api/tags')) return new Response(JSON.stringify({ models: [{ name: 'qwen2.5-coder:1.5b', digest: 'a'.repeat(64) }] }), { status: 200 });
    throw new Error('unexpected_route');
  };
  try {
    const identity = await provider.probeIdentity();
    assert.deepEqual(identity, { serverVersion: '0.40.19', model: 'qwen2.5-coder:1.5b', digest: 'a'.repeat(64) });
    assert.deepEqual(routes, ['http://127.0.0.1:11434/api/version', 'http://127.0.0.1:11434/api/tags']);
    assert.notEqual(provider.configurationFingerprint, new OllamaProvider({ model: 'qwen2.5-coder:1.5b', numCtx: 8192 }).configurationFingerprint);
  } finally { globalThis.fetch = originalFetch; }
});

test('Ollama rejects estimated or reported prompt usage that cannot fit num_ctx with output reserve', async () => {
  const { OllamaProvider } = await import('../src/ai/ollama-provider.js');
  const provider = new OllamaProvider({ model: 'test-model', numCtx: 4096, numPredict: 1024 });
  const signal = AbortSignal.timeout(1000);
  await assert.rejects(provider.countTokens([{ role: 'user', parts: [{ text: 'x'.repeat(9000) }] }], false, signal, 1024), /provider_context_exceeded/);

  const originalFetch = globalThis.fetch;
  globalThis.fetch = async input => {
    const url = String(input);
    if (url.endsWith('/api/version')) return new Response(JSON.stringify({ version: '0.40.19' }), { status: 200 });
    if (url.endsWith('/api/tags')) return new Response(JSON.stringify({ models: [{ name: 'test-model', digest: 'b'.repeat(64) }] }), { status: 200 });
    return ollamaStream([{ model: 'test-model', message: { content: '{}' }, done: true, prompt_eval_count: 3500, eval_count: 12 }]);
  };
  try {
    await assert.rejects(provider.generate({ contents: [{ role: 'user', parts: [{ text: 'small request' }] }], signal, maxOutputTokens: 1024, toolsEnabled: false }), /provider_context_exceeded/);
  } finally { globalThis.fetch = originalFetch; }
});

test('Ollama NDJSON stream merges split native tool call names and arguments and reports progress', async () => {
  const { OllamaProvider } = await import('../src/ai/ollama-provider.js');
  const provider = new OllamaProvider({ model: 'test-model' });
  const originalFetch = globalThis.fetch;
  const progress: Array<{ elapsedMs: number; inputTokens?: number; outputTokens?: number }> = [];
  globalThis.fetch = async input => {
    const url = String(input);
    if (url.endsWith('/api/version')) return new Response(JSON.stringify({ version: '0.40.19' }));
    if (url.endsWith('/api/tags')) return new Response(JSON.stringify({ models: [{ name: 'test-model', digest: 'b'.repeat(64) }] }));
    const events = [
      { model: 'test-model', message: { content: '{"summary":"streamed' }, done: false },
      { model: 'test-model', message: { content: '","findings":[],"behaviorAssessments":[],"uncertainties":[],"limitations":[],"ageRating":{"suggested":"none","descriptors":[],"justification":"none","confidence":0}}', tool_calls: [{ function: { name: 'request_complementary_analysis', arguments: '{"inspector":"covil-' } }] }, done: false },
      { model: 'test-model', message: { tool_calls: [{ function: { name: 'request_complementary_analysis', arguments: 'ast","operation":"analyze"}' } }] }, done: false },
      finalEvent(),
    ];
    return ollamaStream(events, 13);
  };
  try {
    const response = await provider.generate({ contents: [{ role: 'user', parts: [{ text: 'test' }] }], signal: AbortSignal.timeout(1000), maxOutputTokens: 256, toolsEnabled: true,
      onProgress: item => progress.push(item) });
    assert.match(response.text ?? '', /streamed/);
    assert.equal(response.functionCalls[0]?.name, 'request_complementary_analysis');
    assert.deepEqual(response.functionCalls[0]?.args, { inspector: 'covil-ast', operation: 'analyze' });
    assert.ok(progress.length >= 1);
    assert.deepEqual([response.inputTokensUsed, response.outputTokensUsed], [50, 30]);
  } finally { globalThis.fetch = originalFetch; }
});

test('Ollama stream rejects missing terminal event, missing metrics, malformed NDJSON and excessive output tokens', async () => {
  const { OllamaProvider } = await import('../src/ai/ollama-provider.js');
  const provider = new OllamaProvider({ model: 'test-model', numCtx: 8192, numPredict: 256 });
  const originalFetch = globalThis.fetch;
  let mode = 'incomplete';
  globalThis.fetch = async input => {
    const url = String(input);
    if (url.endsWith('/api/version')) return new Response(JSON.stringify({ version: '0.40.19' }));
    if (url.endsWith('/api/tags')) return new Response(JSON.stringify({ models: [{ name: 'test-model', digest: 'b'.repeat(64) }] }));
    if (mode === 'malformed') return new Response('{not-json}\n');
    if (mode === 'missing_metrics') return ollamaStream([{ model: 'test-model', message: { content: '{}' }, done: true }]);
    if (mode === 'too_many_tokens') return ollamaStream([{ model: 'test-model', message: { content: '{}' }, done: true, prompt_eval_count: 50, eval_count: 257 }]);
    return ollamaStream([{ model: 'test-model', message: { content: '{}' }, done: false }]);
  };
  const request = () => provider.generate({ contents: [{ role: 'user', parts: [{ text: 'test' }] }], signal: AbortSignal.timeout(1500), maxOutputTokens: 256, toolsEnabled: false });
  try {
    await assert.rejects(request(), /ollama_stream_incomplete/);
    mode = 'missing_metrics'; await assert.rejects(request(), /ollama_stream_metrics_missing/);
    mode = 'malformed'; await assert.rejects(request(), /ollama_stream_event_invalid|Unexpected token/);
    mode = 'too_many_tokens'; await assert.rejects(request(), /ollama_output_token_limit_exceeded/);
  } finally { globalThis.fetch = originalFetch; }
});

test('Ollama stream cancellation and inactivity timeout cancel the response reader with explicit reasons', async () => {
  const { OllamaProvider } = await import('../src/ai/ollama-provider.js');
  const originalFetch = globalThis.fetch;
  let streamCancelled = false;
  globalThis.fetch = async input => {
    const url = String(input);
    if (url.endsWith('/api/version')) return new Response(JSON.stringify({ version: '0.40.19' }));
    if (url.endsWith('/api/tags')) return new Response(JSON.stringify({ models: [{ name: 'test-model', digest: 'b'.repeat(64) }] }));
    return new Response(new ReadableStream({ start(controller) { controller.enqueue(new TextEncoder().encode('{"model":"test-model","message":{"content":""},"done":false}\n')); }, cancel() { streamCancelled = true; } }));
  };
  try {
    const controller = new AbortController();
    const cancelled = new OllamaProvider({ model: 'test-model', requestTimeoutMs: 3000, inactivityTimeoutMs: 2000, headersTimeoutMs: 1000 })
      .generate({ contents: [], signal: controller.signal, maxOutputTokens: 128, toolsEnabled: false });
    setTimeout(() => controller.abort(new Error('test cancel')), 30);
    await assert.rejects(cancelled, /ollama_cancelled/);
    assert.equal(streamCancelled, true);

    streamCancelled = false;
    const timedProvider = new OllamaProvider({ model: 'test-model', requestTimeoutMs: 2500, inactivityTimeoutMs: 1000, headersTimeoutMs: 1000 });
    await assert.rejects(timedProvider.generate({ contents: [], signal: AbortSignal.timeout(4000), maxOutputTokens: 128, toolsEnabled: false }), /ollama_inactivity_timeout/);
    assert.equal(streamCancelled, true);
  } finally { globalThis.fetch = originalFetch; }
});

test('Ollama distinguishes pre-header and total-generation timeouts and enforces streamed output bounds', async () => {
  const { OllamaProvider } = await import('../src/ai/ollama-provider.js');
  const originalFetch = globalThis.fetch;
  let mode: 'headers' | 'total' | 'output' = 'headers';
  let interval: NodeJS.Timeout | undefined;
  globalThis.fetch = async (input, init) => {
    const url = String(input);
    if (url.endsWith('/api/version')) return new Response(JSON.stringify({ version: '0.40.19' }));
    if (url.endsWith('/api/tags')) return new Response(JSON.stringify({ models: [{ name: 'test-model', digest: 'b'.repeat(64) }] }));
    if (mode === 'headers') return await new Promise<Response>((_resolve, reject) => init?.signal?.addEventListener('abort', () => reject(init.signal?.reason), { once: true }));
    if (mode === 'total') return new Response(new ReadableStream({ start(controller) {
      interval = setInterval(() => controller.enqueue(new TextEncoder().encode('{"model":"test-model","message":{"content":""},"done":false}\n')), 50);
    }, cancel() { if (interval) clearInterval(interval); } }));
    const pieces = Array.from({ length: 60 }, () => ({ model: 'test-model', message: { content: 'x'.repeat(10_000) }, done: false }));
    return ollamaStream([...pieces, finalEvent()]);
  };
  const request = (provider: InstanceType<typeof import('../src/ai/ollama-provider.js').OllamaProvider>) => provider.generate({ contents: [], signal: AbortSignal.timeout(5000), maxOutputTokens: 256, toolsEnabled: false });
  try {
    mode = 'headers';
    await assert.rejects(request(new OllamaProvider({ model: 'test-model', requestTimeoutMs: 2500, headersTimeoutMs: 1000, inactivityTimeoutMs: 1500 })), /ollama_headers_timeout/);
    mode = 'total';
    await assert.rejects(request(new OllamaProvider({ model: 'test-model', requestTimeoutMs: 1500, headersTimeoutMs: 1000, inactivityTimeoutMs: 1200 })), /ollama_total_timeout/);
    mode = 'output';
    await assert.rejects(request(new OllamaProvider({ model: 'test-model', requestTimeoutMs: 3000, headersTimeoutMs: 1000, inactivityTimeoutMs: 2000, numCtx: 8192 })), /ollama_output_limit_exceeded/);
  } finally { if (interval) clearInterval(interval); globalThis.fetch = originalFetch; }
});
