#!/usr/bin/env node
/** Focused, synthetic, explicit-opt-in VTX-005 schema and VTX-006 tool diagnostic. */
import { readFile } from 'node:fs/promises';
import { performance } from 'node:perf_hooks';
import { GoogleGenAI, FunctionCallingConfigMode, ThinkingLevel } from '@google/genai';
import { isValidHom004Payload } from '../dist/src/ai/inspector.js';
import { projectVertexResponseSchemaVariant } from '../dist/src/ai/vertex-schema.js';
import { COMPLEMENTARY_TOOL_DECLARATION } from '../dist/src/ai/vertex-provider.js';
import { loadInstitutionalInstructions } from '../dist/src/ai/procedures.js';
import { buildVertexSchemaDiagnosticPlan, requireVertexDiagnosticAuthorization, summarizeVertexDiagnosticUsage, VERTEX_SCHEMA_DIAGNOSTIC_LIMITS as LIMITS } from '../dist/src/ai/vertex-diagnostic-plan.js';

const MODEL = process.env.COVIL_GEMINI_MODEL ?? 'gemini-3.8-flash';
const LOCATION = process.env.COVIL_GEMINI_LOCATION ?? 'global';
const PROJECT = process.env.COVIL_GEMINI_PROJECT;
const APPLY = process.argv.includes('--apply');
const AUTHORIZED = process.env.COVIL_VERTEX_DIAGNOSTIC_AUTHORIZED === '1';
const PLAN = buildVertexSchemaDiagnosticPlan(MODEL, LOCATION);
const plan = PLAN;
const schema = JSON.parse(await readFile(new URL('../src/schemas/ai-analysis.schema.json', import.meta.url), 'utf8'));
const variants = [
  ['drop_maxItems_gte_30', { removeLargeArrayMaxima: true }],
  ['drop_all_maxItems', { removeAllArrayMaxima: true }],
  ['drop_minItems', { removeAllArrayMaxima: true, removeArrayMinima: true }],
  ['drop_numeric_bounds', { removeAllArrayMaxima: true, removeArrayMinima: true, removeNumericBounds: true }],
  ['drop_enums', { removeAllArrayMaxima: true, removeArrayMinima: true, removeNumericBounds: true, removeEnums: true }],
];
const forbidden = /(?:Bearer\s+\S+|AIza[A-Za-z0-9_-]{20,}|ya29\.[A-Za-z0-9._-]+|\/home\/[^\s:)]+|\/tmp\/[^\s:)]+)/gi;
function sanitize(text) { return String(text ?? '').replace(forbidden, '[redacted]').replace(/[\r\n\t]+/g, ' ').slice(0, 500); }
function getApiError(error) {
  let parsed = {};
  try { parsed = JSON.parse(error?.message ?? ''); } catch { /* SDK messages can be plain text. */ }
  const inner = parsed.error ?? parsed;
  return { httpStatus: Number.isInteger(error?.status) ? error.status : null,
    code: typeof inner.status === 'string' ? inner.status : null, message: sanitize(inner.message ?? error?.message),
    details: Array.isArray(inner.details) ? inner.details.slice(0, 4).map(d => ({ field: sanitize(d.field), reason: sanitize(d.reason),
      violations: Array.isArray(d.fieldViolations) ? d.fieldViolations.slice(0, 4).map(v => ({ field: sanitize(v.field), description: sanitize(v.description) })) : [] })) : [] };
}
const state = { generations: 0, countTokens: 0, started: performance.now() };
if (!APPLY) {
  process.stdout.write(`${JSON.stringify({ state: 'plan_only', plan: PLAN, sequence: variants.map(([id]) => ({ id: `VTX-005-${id}` })), nextAfterValid: 'VTX-006 tool cycle', noCallsMade: true }, null, 2)}\n`);
  process.exit(0);
}
requireVertexDiagnosticAuthorization(APPLY, AUTHORIZED);
if (!PROJECT) throw new Error('COVIL_GEMINI_PROJECT_required');
if (PLAN.conservativeCostEstimateUsd > LIMITS.hardCostCapUsd) throw new Error('diagnostic_cost_ceiling_exceeded');

const client = new GoogleGenAI({ vertexai: true, project: PROJECT, location: LOCATION, apiVersion: 'v1',
  httpOptions: { timeout: LIMITS.requestTimeoutMs, retryOptions: { attempts: 1 } } });
const report = { schemaVersion: 'covil.vertex-focused-diagnostic/1.0', state: 'running', plan,
  startedAt: new Date().toISOString(), vtx005: [], vtx006: { state: 'not_run' } };
const baseContents = [{ role: 'user', parts: [{ text: 'Synthetic compatibility test only. Return the smallest valid JSON object for this schema: summary="Synthetic schema check"; findings=[]; behaviorAssessments=[]; uncertainties=[]; limitations=[]; ageRating={suggested:"none",descriptors:[],justification:"Synthetic",confidence:0}. Do not invent evidence.' }] }];

async function request(config, contents, label) {
  if (state.generations >= LIMITS.maxBillableGenerationCalls) throw new Error('generation_call_limit');
  if (performance.now() - state.started >= LIMITS.maxWallMs) throw new Error('aggregate_wall_limit');
  const signal = AbortSignal.timeout(Math.min(LIMITS.requestTimeoutMs, LIMITS.maxWallMs - (performance.now() - state.started)));
  const countConfig = { abortSignal: signal,
    ...(config.systemInstruction ? { systemInstruction: config.systemInstruction } : {}),
    generationConfig: { responseMimeType: 'application/json', ...(config.responseJsonSchema ? { responseJsonSchema: config.responseJsonSchema } : {}) },
    ...(config.tools ? { tools: config.tools } : {}) };
  let count;
  try {
    count = await client.models.countTokens({ model: MODEL, contents, config: countConfig });
    state.countTokens++;
  } catch (error) {
    state.countTokens++;
    return { response: null, row: { label, state: 'count_failed', durationMs: null, error: getApiError(error) } };
  }
  const structuredBytes = Buffer.byteLength(JSON.stringify({
    responseMimeType: config.responseMimeType ?? 'application/json',
    ...(config.responseJsonSchema ? { responseJsonSchema: config.responseJsonSchema } : {}),
    ...(config.tools ? { tools: config.tools, toolConfig: config.toolConfig } : {}),
  }), 'utf8');
  const reservedInputTokens = count.totalTokens + structuredBytes;
  if (!Number.isSafeInteger(count.totalTokens) || reservedInputTokens > LIMITS.maxInputTokensPerCall)
    return { response: null, row: { label, state: 'budget_rejected', countTokensEstimate: Number.isSafeInteger(count.totalTokens) ? count.totalTokens : null,
      structuredPayloadBytesReservedAsTokens: structuredBytes, conservativeInputReservation: reservedInputTokens,
      reason: 'conservative_input_reservation_limit_exceeded' } };
  const started = performance.now();
  try {
    const response = await client.models.generateContent({ model: MODEL, contents, config: { ...config, maxOutputTokens: LIMITS.maxOutputTokensPerCall, abortSignal: signal } });
    state.generations++;
    const candidate = response.candidates?.[0];
    return { response, row: { label, state: 'accepted', durationMs: Math.round(performance.now() - started), countTokensEstimate: count.totalTokens,
      structuredPayloadBytesReservedAsTokens: structuredBytes, conservativeInputReservation: reservedInputTokens,
      inputTokensReported: response.usageMetadata?.promptTokenCount ?? null, candidatesTokensReported: response.usageMetadata?.candidatesTokenCount ?? null,
      thinkingTokensReported: response.usageMetadata?.thoughtsTokenCount ?? null, finishReason: candidate?.finishReason ?? null,
      responsePresent: Boolean(response.text), jsonState: 'not_checked', institutionalSchemaState: 'not_checked' } };
  } catch (error) {
    state.generations++;
    return { response: null, row: { label, state: 'rejected', durationMs: Math.round(performance.now() - started), countTokensEstimate: count.totalTokens,
      structuredPayloadBytesReservedAsTokens: structuredBytes, conservativeInputReservation: reservedInputTokens,
      error: getApiError(error) } };
  }
}

let acceptedSchema = null;
for (const [id, options] of variants) {
  const projected = projectVertexResponseSchemaVariant(schema, options);
  const result = await request({ responseMimeType: 'application/json', responseJsonSchema: projected }, baseContents, `VTX-005-${id}`);
  if (result.response) {
    const response = result.response;
    const candidate = response.candidates?.[0];
    if (candidate?.finishReason === 'MAX_TOKENS') {
      result.row.jsonState = response.text ? 'possibly_truncated' : 'empty';
      result.row.institutionalSchemaState = 'not_evaluable_output_exhausted';
      report.vtx005.push(result.row);
      break;
    }
    try {
      const value = JSON.parse(response.text ?? '');
      result.row.jsonState = 'valid_json';
      result.row.institutionalSchemaState = isValidHom004Payload(value) ? 'valid' : 'invalid';
      if (result.row.institutionalSchemaState === 'valid') acceptedSchema = projected;
    } catch { result.row.jsonState = response.text ? 'invalid_json' : 'empty'; result.row.institutionalSchemaState = 'not_evaluable'; }
  }
  report.vtx005.push(result.row);
  process.stderr.write(`${result.row.label}: ${result.row.state}; local-schema=${result.row.institutionalSchemaState ?? 'not-evaluated'}\n`);
  if (acceptedSchema) break;
  if (result.row.state === 'count_failed' || result.row.state === 'budget_rejected') break;
  if (result.row.state === 'rejected') continue;
  if (result.row.jsonState !== 'valid_json') break;
}

if (acceptedSchema) {
  const functionCallConfig = { responseMimeType: 'application/json', responseJsonSchema: acceptedSchema,
    systemInstruction: loadInstitutionalInstructions().content,
    thinkingConfig: { thinkingLevel: ThinkingLevel.LOW }, tools: [{ functionDeclarations: [COMPLEMENTARY_TOOL_DECLARATION] }],
    toolConfig: { functionCallingConfig: { mode: FunctionCallingConfigMode.AUTO } } };
  const toolPrompt = [{ role: 'user', parts: [{ text: 'Synthetic tools-compatibility test. Request exactly one complementary operation: inspector=context, operation=retrieve, scope.fileRefs=["file-00001"], with a short synthetic justification and question. Do not claim any package evidence.' }] }];
  const first = await request(functionCallConfig, toolPrompt, 'VTX-006-tool_request');
  report.vtx006.request = first.row;
  const calls = first.response?.functionCalls ?? [];
  if (calls.length === 1 && calls[0]?.name === 'request_complementary_analysis' && first.response?.candidates?.[0]?.content) {
    const call = calls[0];
    const args = call.args;
    const validArgs = args && args.inspector === 'context' && args.operation === 'retrieve' && args.scope?.fileRefs?.length === 1 &&
      args.scope.fileRefs[0] === 'file-00001' && typeof args.justification === 'string' && typeof args.question === 'string';
    report.vtx006.toolCall = { state: validArgs ? 'synthetic_arguments_valid' : 'invalid_tool_arguments', argumentsNotExecuted: true };
    if (validArgs) {
      const contents = [...toolPrompt, first.response.candidates[0].content,
        { role: 'user', parts: [{ functionResponse: { name: call.name, response: { state: 'completed', summary: 'Synthetic diagnostic result only.' }, ...(call.id ? { id: call.id } : {}) } }] }];
      const final = await request(functionCallConfig, contents, 'VTX-006-tool_result_and_structured_response');
      report.vtx006.result = final.row;
      if (final.response?.text) {
        try {
          const valid = isValidHom004Payload(JSON.parse(final.response.text));
          report.vtx006.result.jsonState = 'valid_json';
          report.vtx006.result.institutionalSchemaState = valid ? 'valid' : 'invalid';
          report.vtx006.responseInstitutionalSchema = valid ? 'valid' : 'invalid';
        } catch {
          report.vtx006.result.jsonState = 'invalid_json';
          report.vtx006.responseInstitutionalSchema = 'invalid_json';
        }
      }
    }
  } else report.vtx006.toolCall = { state: 'not_requested_or_invalid', toolCallCount: calls.length };
  report.vtx006.state = first.row.state !== 'accepted' ? 'failed'
    : report.vtx006.toolCall?.state === 'synthetic_arguments_valid' && report.vtx006.result?.state === 'accepted' && report.vtx006.responseInstitutionalSchema === 'valid'
      ? 'completed' : 'partial';
} else report.vtx006.reason = 'No VTX-005 response passed the original institutional schema without repair.';

report.completedAt = new Date().toISOString();
report.durationMs = Math.round(performance.now() - state.started);
report.generationCalls = state.generations;
report.countTokenCalls = state.countTokens;
const usageRows = [...report.vtx005, ...(report.vtx006.request ? [report.vtx006.request] : []), ...(report.vtx006.result ? [report.vtx006.result] : [])];
report.usageAccounting = summarizeVertexDiagnosticUsage(usageRows, { inputUsdPerMillionTokens: LIMITS.inputUsdPerMillionTokens,
  outputUsdPerMillionTokens: LIMITS.outputUsdPerMillionTokens });
report.state = !acceptedSchema ? 'no_functional_projection_found' : report.vtx006.state === 'completed' ? 'completed' : 'partial';
const maxCost = (state.generations * LIMITS.maxInputTokensPerCall * LIMITS.inputUsdPerMillionTokens +
  state.generations * LIMITS.maxOutputTokensPerCall * LIMITS.outputUsdPerMillionTokens) / 1_000_000 * LIMITS.costMargin;
report.reservedConservativeCostUsd = Number(maxCost.toFixed(6));
process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
if (report.state !== 'completed') process.exitCode = 1;
