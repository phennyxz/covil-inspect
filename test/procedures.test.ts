import { strict as assert } from 'node:assert';
import { test } from 'node:test';
import { loadInstitutionalInstructions, selectProcedures, verifyProcedureResources } from '../src/ai/procedures.js';
import { validateOllamaConfiguration } from '../src/ai/ollama-provider.js';
import type { LocalRound } from '../src/deterministic/local-round.js';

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
  assert.equal(LIMITED_HARDWARE_EXPERIMENTAL_PROFILE.cpuOnly, true);
});

test('Ollama adapter accepts only strict tool request shapes and disables remote redirects', async () => {
  const { OllamaProvider } = await import('../src/ai/ollama-provider.js');
  const provider = new OllamaProvider({ model: 'test-model' });
  const originalFetch = globalThis.fetch;
  let posted: Record<string, unknown> | undefined;
  globalThis.fetch = async (input, init) => {
    const url = String(input);
    if (url.endsWith('/api/version')) return new Response(JSON.stringify({ version: '0.40.19' }), { status: 200 });
    if (url.endsWith('/api/tags')) return new Response(JSON.stringify({ models: [{ name: 'test-model', digest: 'b'.repeat(64) }] }), { status: 200 });
    assert.equal(url, 'http://127.0.0.1:11434/api/chat');
    assert.equal(init?.redirect, 'error');
    posted = JSON.parse(String(init?.body)) as Record<string, unknown>;
    return new Response(JSON.stringify({ model: 'test-model', message: { content: JSON.stringify({ summary: 'Tool call requested.', findings: [], behaviorAssessments: [], uncertainties: [], limitations: [], ageRating: { suggested: 'none', descriptors: [], justification: 'No rating.', confidence: 0 }, toolRequests: [{ name: 'request_complementary_analysis', arguments: { inspector: 'covil-ast', operation: 'analyze', scope: { fileRefs: ['file-00001'] }, justification: 'Clarify static capability use.', question: 'Which capability is referenced?' } }] }) }, prompt_eval_count: 50, eval_count: 30 }), { status: 200, headers: { 'content-type': 'application/json' } });
  };
  try {
    const response = await provider.generate({ contents: [{ role: 'user', parts: [{ text: 'untrusted test data' }] }], signal: AbortSignal.timeout(1000), maxOutputTokens: 256, toolsEnabled: true });
    assert.equal(response.functionCalls.length, 1);
    assert.equal(response.functionCalls[0]?.name, 'request_complementary_analysis');
    assert.equal(response.inputTokensUsed, 50);
    assert.equal(response.outputTokensUsed, 30);
    assert.equal((posted?.options as Record<string, unknown>).num_gpu, 0);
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
    return new Response(JSON.stringify({ model: 'test-model', message: { content: '{}' }, prompt_eval_count: 3500, eval_count: 12 }), { status: 200 });
  };
  try {
    await assert.rejects(provider.generate({ contents: [{ role: 'user', parts: [{ text: 'small request' }] }], signal, maxOutputTokens: 1024, toolsEnabled: false }), /provider_context_exceeded/);
  } finally { globalThis.fetch = originalFetch; }
});
