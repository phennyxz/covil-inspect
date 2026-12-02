import { Ajv2020 } from 'ajv/dist/2020.js';
import outputSchema from '../schemas/ai-analysis.schema.json' with { type: 'json' };

const validateSyntheticResponse = new Ajv2020({ strict: true, allErrors: true }).compile(outputSchema);
const MAX_SCHEMA_ERRORS = 40;
const MAX_RESPONSE_BYTES = 32 * 1024;

export interface CognitiveSchemaError {
  field: string;
  constraint: string;
  message: string;
}

/** AbortSignal.timeout requires an integer; round a deadline remainder down without extending it. */
export function boundedTimeoutMs(configuredTimeoutMs: number, remainingMs: number): number {
  if (!Number.isFinite(configuredTimeoutMs) || configuredTimeoutMs <= 0 || !Number.isFinite(remainingMs)) return 1;
  return Math.max(1, Math.floor(Math.min(configuredTimeoutMs, remainingMs)));
}

export type SyntheticFormatResult =
  | { status: 'json_valid'; value: unknown }
  | { status: 'invalid_json'; parseError: string }
  | { status: 'output_limit_reached'; jsonValid: boolean; parseError?: string };

/** A provider-reported output cap makes the response incomplete even if its JSON happens to parse. */
export function parseSyntheticProviderOutput(response: string, finishReason: string | undefined): SyntheticFormatResult {
  let value: unknown;
  let parseError: string | undefined;
  try { value = JSON.parse(response); }
  catch (error) { parseError = error instanceof Error ? error.message.slice(0, 300) : 'json_parse_failed'; }
  if (finishReason === 'MAX_TOKENS') return { status: 'output_limit_reached', jsonValid: parseError === undefined, ...(parseError ? { parseError } : {}) };
  if (parseError) return { status: 'invalid_json', parseError };
  return { status: 'json_valid', value };
}

export interface SyntheticProviderCompletion {
  finishReason?: string;
  modelVersion?: string;
  inputTokensUsed?: number;
  outputTokensUsed?: number;
  usage?: { promptTokenCount?: number; candidatesTokenCount?: number; thoughtsTokenCount?: number; totalTokenCount?: number };
}

/** Whitelist only token counters and completion metadata; never persist provider payloads here. */
export function syntheticProviderCompletionMetadata(response: SyntheticProviderCompletion) {
  const usage = response.usage;
  return {
    finishReason: response.finishReason ?? null,
    modelVersion: response.modelVersion ?? null,
    inputUsageState: response.inputTokensUsed !== undefined ? 'complete' as const
      : usage?.promptTokenCount !== undefined ? 'partial' as const : 'unavailable' as const,
    outputUsageState: response.outputTokensUsed !== undefined ? 'complete' as const
      : usage?.candidatesTokenCount !== undefined || usage?.thoughtsTokenCount !== undefined || usage?.totalTokenCount !== undefined ? 'partial' as const : 'unavailable' as const,
    usage: {
      promptTokenCount: usage?.promptTokenCount ?? null,
      candidatesTokenCount: usage?.candidatesTokenCount ?? null,
      thoughtsTokenCount: usage?.thoughtsTokenCount ?? null,
      totalTokenCount: usage?.totalTokenCount ?? null,
      outputTokensUsed: response.outputTokensUsed ?? null,
    },
  };
}

/** This diagnostic is intentionally consumed only by the synthetic cognitive runner. */
export function cognitiveSchemaErrors(value: unknown): CognitiveSchemaError[] {
  if (validateSyntheticResponse(value)) return [];
  return (validateSyntheticResponse.errors ?? []).slice(0, MAX_SCHEMA_ERRORS).map(error => ({
    field: (error.instancePath || '/').slice(0, 160),
    constraint: error.keyword.slice(0, 80),
    message: (error.message ?? 'schema constraint failed').slice(0, 200),
  }));
}

/** Keeps only a bounded excerpt from synthetic model output; never used for submitted packages. */
export function boundedSyntheticResponse(response: string): { excerpt: string; responseBytes: number; truncated: boolean } {
  const bytes = Buffer.from(response, 'utf8');
  const truncated = bytes.byteLength > MAX_RESPONSE_BYTES;
  const excerpt = bytes.subarray(0, MAX_RESPONSE_BYTES).toString('utf8').replace(/\uFFFD$/u, '');
  return { excerpt, responseBytes: bytes.byteLength, truncated };
}
