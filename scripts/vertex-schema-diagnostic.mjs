#!/usr/bin/env node
/** Bounded, synthetic, opt-in Vertex request compatibility diagnostic. */
import { readFile } from 'node:fs/promises';
import { GoogleGenAI, FunctionCallingConfigMode, ThinkingLevel } from '@google/genai';
import { Ajv2020 } from 'ajv/dist/2020.js';
import { projectVertexFunctionSchema, projectVertexResponseSchema } from '../dist/src/ai/vertex-schema.js';
import { loadInstitutionalInstructions } from '../dist/src/ai/procedures.js';
import { isValidHom004Payload } from '../dist/src/ai/inspector.js';
import { buildVertexSchemaDiagnosticPlan, requireVertexDiagnosticAuthorization, VERTEX_SCHEMA_DIAGNOSTIC_LIMITS as LIMITS } from '../dist/src/ai/vertex-diagnostic-plan.js';
import { COMPLEMENTARY_TOOL_DECLARATION } from '../dist/src/ai/vertex-provider.js';

const MODEL = process.env.COVIL_GEMINI_MODEL ?? 'gemini-3.8-flash';
const LOCATION = process.env.COVIL_GEMINI_LOCATION ?? 'global';
const PROJECT = process.env.COVIL_GEMINI_PROJECT;
const MAX_INPUT = LIMITS.maxInputTokensPerCall;
const MAX_OUTPUT = LIMITS.maxOutputTokensPerCall;
const MAX_CALLS = LIMITS.maxBillableGenerationCalls;
const MAX_WALL_MS = LIMITS.maxWallMs;
const REQUEST_TIMEOUT_MS = LIMITS.requestTimeoutMs;
const IN_USD_PER_M = LIMITS.inputUsdPerMillionTokens;
const OUT_USD_PER_M = LIMITS.outputUsdPerMillionTokens;
const PLAN = buildVertexSchemaDiagnosticPlan(MODEL, LOCATION);
const ESTIMATED_CEILING = PLAN.conservativeCostEstimateUsd;
const AUTH = process.env.COVIL_VERTEX_DIAGNOSTIC_AUTHORIZED === '1';
const APPLY = process.argv.includes('--apply');
const fullSchema = JSON.parse(await readFile(new URL('../src/schemas/ai-analysis.schema.json', import.meta.url), 'utf8'));

const progressive = [];
const incrementalSchema = { type: 'object', properties: { answer: { type: 'number' } }, required: ['answer'] };
incrementalSchema.properties.details = { type: 'object', properties: { unit: { type: 'string' } }, required: ['unit'] };
incrementalSchema.required.push('details');
progressive.push(['nested_object', structuredClone(incrementalSchema)]);
incrementalSchema.properties.values = { type: 'array', items: { type: 'number' }, minItems: 1, maxItems: 3 };
incrementalSchema.required.push('values');
progressive.push(['array', structuredClone(incrementalSchema)]);
incrementalSchema.properties.label = { type: 'string', enum: ['four', '4'] };
progressive.push(['enum', structuredClone(incrementalSchema)]);
incrementalSchema.properties.note = { type: 'string' };
incrementalSchema.required.push('label', 'note');
progressive.push(['required_fields', structuredClone(incrementalSchema)]);
incrementalSchema.properties.answer = { type: 'number', minimum: 0, maximum: 10 };
progressive.push(['numeric_constraints', structuredClone(incrementalSchema)]);
incrementalSchema.properties.details.properties.unit = { type: 'string', minLength: 1, maxLength: 20 };
progressive.push(['text_constraints', structuredClone(incrementalSchema)]);
incrementalSchema.additionalProperties = false;
incrementalSchema.properties.details.additionalProperties = false;
progressive.push(['additional_properties', structuredClone(incrementalSchema)]);

const prompt = 'Synthetic compatibility check only. What is 2+2? Follow the requested output format exactly.';
const tests = [
  { id: 'VTX-001', name: 'minimal_text', config: {}, contents: prompt },
  { id: 'VTX-002', name: 'json_mime_only', config: { responseMimeType: 'application/json' }, contents: `Return JSON with one property answer equal to 4.\n${prompt}` },
  { id: 'VTX-003', name: 'minimal_numeric_schema', config: { responseMimeType: 'application/json', responseJsonSchema: { type: 'object', properties: { answer: { type: 'number' } }, required: ['answer'] } }, contents: 'Return {"answer":4}.' },
  ...progressive.map(([name, schema]) => ({ id: 'VTX-004', name, config: { responseMimeType: 'application/json', responseJsonSchema: schema }, contents: 'Return the requested JSON answer for 2+2 with details.unit="sum", values=[4], and label="four".' })),
  { id: 'VTX-005', name: 'institutional_schema_only', config: { responseMimeType: 'application/json', responseJsonSchema: projectVertexResponseSchema(fullSchema) }, contents: 'Return a schema-valid synthetic response. Use empty findings and behaviorAssessments, an empty uncertainty and limitation list, and no external references.' },
  { id: 'VTX-006', name: 'institutional_generation_configuration', config: {
    systemInstruction: loadInstitutionalInstructions().content,
    responseMimeType: 'application/json', responseJsonSchema: projectVertexResponseSchema(fullSchema),
    thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
    tools: [{ functionDeclarations: [COMPLEMENTARY_TOOL_DECLARATION] }],
    toolConfig: { functionCallingConfig: { mode: FunctionCallingConfigMode.AUTO } },
  }, contents: 'This is synthetic transport and configuration testing. Respond with a minimal schema-compatible result; do not request a tool.' },
];

function safeMessage(error) {
  const message = error instanceof Error ? error.message : String(error);
  return message.replace(/https?:\/\/[^\s)]+/g, '[endpoint]')
    .replace(/\bBearer\s+\S+/gi, 'Bearer [redacted]')
    .replace(/\b(?:AIza|ya29\.)[A-Za-z0-9._-]+\b/g, '[credential]')
    .replace(/(?:\/home\/|\/tmp\/)[^\s:)]+/g, '[local-path]')
    .replace(/[\r\n\t]+/g, ' ').slice(0, 600);
}

function apiError(error) {
  const value = error && typeof error === 'object' ? error : new Error(String(error));
  const message = safeMessage(value);
  let api = {};
  try { api = JSON.parse(value.message); } catch { /* SDK may expose a non-JSON message. */ }
  const inner = api.error && typeof api.error === 'object' ? api.error : api;
  const details = Array.isArray(inner.details) ? inner.details.slice(0, 8).map(item => ({
    reason: typeof item.reason === 'string' ? item.reason.slice(0, 120) : undefined,
    field: typeof item.field === 'string' ? item.field.replace(/[^A-Za-z0-9_.$/[\]-]/g, '').slice(0, 160) : undefined,
    violations: Array.isArray(item.fieldViolations) ? item.fieldViolations.slice(0, 8).map(violation => ({
      field: typeof violation.field === 'string' ? violation.field.replace(/[^A-Za-z0-9_.$/[\]-]/g, '').slice(0, 160) : undefined,
      description: typeof violation.description === 'string' ? safeMessage(new Error(violation.description)).slice(0, 240) : undefined,
    })) : undefined,
  })) : [];
  const status = Number.isInteger(value.status) ? value.status : null;
  const messageText = value.message;
  const errorName = typeof value.name === 'string' ? value.name : '';
  const category = /per_request_input_token_cap_exceeded|countTokens_invalid_result/.test(messageText) ? 'local_budget_or_count_validation'
    : status === 401 ? 'authentication_failure'
      : status === 403 ? 'authorization_failure'
        : status === 404 ? 'model_or_endpoint_unavailable'
          : status === 400 ? 'invalid_argument_generation_or_schema'
            : status === 429 ? 'quota_or_rate_limit'
              : status === 408 || status === 504 || errorName === 'TimeoutError' || errorName === 'AbortError' ? 'timeout'
                : status !== null && status >= 500 ? 'provider_service_failure'
                  : status === null && /ECONN|ENOTFOUND|EAI_AGAIN|fetch failed/i.test(messageText) ? 'transport_failure'
                    : 'provider_failure_cause_unknown';
  return { httpStatus: status,
    category,
    code: typeof inner.status === 'string' ? inner.status : (typeof inner.code === 'number' ? String(inner.code) : null),
    message: typeof inner.message === 'string' ? safeMessage(new Error(inner.message)) : message,
    details,
  };
}

const plan = PLAN;

if (!APPLY) {
  process.stdout.write(`${JSON.stringify({ state: 'plan_only', plan, tests: tests.map(({ id, name }) => ({ id, name })) }, null, 2)}\n`);
  process.stderr.write('No Vertex requests were made. Add --apply and COVIL_VERTEX_DIAGNOSTIC_AUTHORIZED=1 only after explicit operator approval.\n');
  process.exit(0);
}
requireVertexDiagnosticAuthorization(APPLY, AUTH);
if (!AUTH) throw new Error('explicit_operator_authorization_required: set COVIL_VERTEX_DIAGNOSTIC_AUTHORIZED=1 after approving the displayed request and cost ceiling');
if (!PROJECT) throw new Error('COVIL_GEMINI_PROJECT_required');
if (ESTIMATED_CEILING > LIMITS.hardCostCapUsd) throw new Error('diagnostic_cost_ceiling_exceeded');

const client = new GoogleGenAI({ vertexai: true, project: PROJECT, location: LOCATION, apiVersion: 'v1',
  httpOptions: { timeout: REQUEST_TIMEOUT_MS, retryOptions: { attempts: 1 } } });
const report = { schemaVersion: 'covil.vertex-schema-diagnostic/1.0', state: 'running', plan,
  startedAt: new Date().toISOString(), tests: [] };
const diagnosticStarted = performance.now();
process.stderr.write(`Starting bounded synthetic Vertex diagnostic: up to ${MAX_CALLS} generation calls, estimated ceiling $${ESTIMATED_CEILING.toFixed(4)}.\n`);
for (let testIndex = 0; testIndex < tests.length; testIndex += 1) {
  const item = tests[testIndex];
  const started = performance.now();
  const remainingMs = MAX_WALL_MS - (performance.now() - diagnosticStarted);
  if (remainingMs <= 0) {
    for (const skipped of tests.slice(testIndex)) report.tests.push({ id: skipped.id, name: skipped.name, state: 'skipped', reason: 'aggregate_wall_budget_exhausted' });
    break;
  }
  const signal = AbortSignal.timeout(Math.min(REQUEST_TIMEOUT_MS, remainingMs));
  const row = { id: item.id, name: item.name, state: 'failed', modelRequested: MODEL, apiVersion: 'v1',
    inputTokensConfirmed: null, outputTokensConfirmed: null, thinkingTokensConfirmed: null,
    reservedInputTokens: null, reservedOutputTokens: MAX_OUTPUT,
    configFields: Object.keys(item.config).filter(key => key !== 'systemInstruction'),
    systemInstructionIncluded: Boolean(item.config.systemInstruction),
    toolsIncluded: Boolean(item.config.tools), finishReason: null, durationMs: null, error: null };
  try {
    const contents = [{ role: 'user', parts: [{ text: item.contents }] }];
    const countConfig = {
      ...(item.config.systemInstruction ? { systemInstruction: item.config.systemInstruction } : {}),
      ...(item.config.responseMimeType || item.config.responseJsonSchema ? { generationConfig: {
        ...(item.config.responseMimeType ? { responseMimeType: item.config.responseMimeType } : {}),
        ...(item.config.responseJsonSchema ? { responseJsonSchema: item.config.responseJsonSchema } : {}),
      } } : {}),
      ...(item.config.tools ? { tools: item.config.tools } : {}),
      abortSignal: signal,
    };
    const count = await client.models.countTokens({ model: MODEL, contents, ...(Object.keys(countConfig).length ? { config: countConfig } : {}) });
    if (!Number.isSafeInteger(count.totalTokens) || count.totalTokens < 0) throw new Error('countTokens_invalid_result');
    row.reservedInputTokens = count.totalTokens;
    row.reservedCostUsd = Number(((count.totalTokens * IN_USD_PER_M + MAX_OUTPUT * OUT_USD_PER_M) / 1_000_000).toFixed(8));
    if (count.totalTokens > MAX_INPUT) throw new Error('per_request_input_token_cap_exceeded');
    const response = await client.models.generateContent({ model: MODEL, contents,
      config: { ...item.config, maxOutputTokens: MAX_OUTPUT, abortSignal: signal } });
    const candidate = response.candidates?.[0];
    row.state = 'completed';
    row.modelReported = response.modelVersion ?? null;
    row.inputTokensConfirmed = response.usageMetadata?.promptTokenCount ?? null;
    row.outputTokensConfirmed = response.usageMetadata?.candidatesTokenCount ?? null;
    row.thinkingTokensConfirmed = response.usageMetadata?.thoughtsTokenCount ?? null;
    row.confirmedCostUsd = row.inputTokensConfirmed !== null && row.outputTokensConfirmed !== null
      ? Number(((row.inputTokensConfirmed * IN_USD_PER_M + (row.outputTokensConfirmed + (row.thinkingTokensConfirmed ?? 0)) * OUT_USD_PER_M) / 1_000_000).toFixed(8)) : null;
    row.finishReason = candidate?.finishReason ?? null;
    row.responsePresent = typeof response.text === 'string' && response.text.length > 0;
    row.responseValidation = { state: 'not_checked', errors: [] };
    if (item.id === 'VTX-001') row.responseValidation.state = row.responsePresent ? 'text_present' : 'empty';
    else if (row.responsePresent) {
      try {
        const parsed = JSON.parse(response.text);
        if (item.id === 'VTX-005' || item.id === 'VTX-006') {
          const valid = isValidHom004Payload(parsed);
          row.responseValidation = { state: valid ? 'valid_institutional_schema' : 'institutional_schema_invalid', errors: valid ? [] : ['institutional_schema_validation_failed'] };
        } else if (item.config.responseJsonSchema) {
          const validate = new Ajv2020({ strict: false, allErrors: true }).compile(item.config.responseJsonSchema);
          const valid = validate(parsed);
          row.responseValidation = { state: valid ? 'valid_requested_schema' : 'requested_schema_invalid',
            errors: (validate.errors ?? []).slice(0, 12).map(error => ({ path: error.instancePath.slice(0, 200), keyword: error.keyword })) };
        } else row.responseValidation.state = 'valid_json';
      } catch {
        row.responseValidation = { state: 'invalid_json', errors: ['json_parse_failed'] };
      }
    } else row.responseValidation.state = 'empty';
  } catch (error) {
    row.error = apiError(error);
  }
  row.durationMs = Math.round(performance.now() - started);
  report.tests.push(row);
  process.stderr.write(`${row.id} ${row.name}: ${row.state} ${row.durationMs}ms${row.error ? ` ${row.error.code ?? 'provider_error'}` : ''}\n`);
  if (row.state !== 'completed') {
    for (const skipped of tests.slice(testIndex + 1)) report.tests.push({ id: skipped.id, name: skipped.name, state: 'skipped', reason: 'stopped_after_prior_failure' });
    break;
  }
}
report.completedAt = new Date().toISOString();
report.durationMs = Math.round(performance.now() - diagnosticStarted);
report.state = report.tests.length === tests.length && report.tests.every(test => test.state === 'completed') ? 'completed' : 'partial';
report.reservedCostUsd = Number(report.tests.reduce((sum, item) => sum + (item.reservedCostUsd ?? 0), 0).toFixed(8));
report.confirmedCostUsd = report.tests.length > 0 && report.tests.every(item => item.state === 'completed' && item.confirmedCostUsd !== null)
  ? Number(report.tests.reduce((sum, item) => sum + item.confirmedCostUsd, 0).toFixed(8)) : null;
process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
if (report.state !== 'completed') process.exitCode = 1;
