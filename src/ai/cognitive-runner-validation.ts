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
