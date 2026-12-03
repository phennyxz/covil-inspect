import { FunctionCallingConfigMode, GoogleGenAI, ThinkingLevel, type Content, type FunctionDeclaration, type Tool } from '@google/genai';
import outputSchema from '../schemas/ai-analysis.schema.json' with { type: 'json' };
import type { GeminiConfiguration, AiProvider, AiProviderRequest, AiProviderResponse } from './contracts.js';
import { validateGeminiConfiguration } from './contracts.js';
import { loadInstitutionalInstructions } from './procedures.js';
import { projectVertexFunctionSchema, projectVertexResponseSchema, projectVertexResponseSchemaVariant } from './vertex-schema.js';

const INSTITUTIONAL_INSTRUCTIONS = loadInstitutionalInstructions().content;
const VERTEX_RESPONSE_SCHEMA = projectVertexResponseSchemaVariant(outputSchema, { removeLargeArrayMaxima: true });

export const COMPLEMENTARY_TOOL_DECLARATION: FunctionDeclaration = {
  name: 'request_complementary_analysis',
  description: 'Request one bounded local analysis. The orchestrator validates and may refuse it; this function cannot execute commands or access the host directly.',
  parametersJsonSchema: projectVertexFunctionSchema({
    type: 'object', additionalProperties: false,
    required: ['inspector', 'operation', 'scope', 'justification', 'question'],
    properties: {
      inspector: { type: 'string', enum: ['clamav', 'yara', 'osv-scanner', 'gitleaks', 'retirejs', 'semgrep', 'covil-ast', 'context'] },
      operation: { type: 'string', enum: ['analyze', 'retrieve'] },
      scope: { type: 'object', additionalProperties: false, required: ['fileRefs'], properties: { fileRefs: { type: 'array', minItems: 1, maxItems: 12, uniqueItems: true, items: { type: 'string' } } } },
      justification: { type: 'string', minLength: 1, maxLength: 1000 },
      question: { type: 'string', minLength: 1, maxLength: 1000 },
    },
  }),
};

function registeredTool(): Tool {
  return { functionDeclarations: [COMPLEMENTARY_TOOL_DECLARATION] };
}

/** Gemini 3.x request config: candidateCount is rejected by the API and temperature is ignored. */
export function vertexStructuredGenerationConfig(options: { signal: AbortSignal; maxOutputTokens: number; toolsEnabled: boolean; responseSchema?: Record<string, unknown> }) {
  return { systemInstruction: INSTITUTIONAL_INSTRUCTIONS, abortSignal: options.signal, maxOutputTokens: options.maxOutputTokens,
    responseMimeType: 'application/json' as const, responseJsonSchema: options.responseSchema ? projectVertexResponseSchema(options.responseSchema) : VERTEX_RESPONSE_SCHEMA,
    ...(options.toolsEnabled ? { tools: [registeredTool()], toolConfig: { functionCallingConfig: { mode: FunctionCallingConfigMode.AUTO } } } : {}),
    thinkingConfig: { thinkingLevel: ThinkingLevel.LOW } };
}

export class VertexGeminiProvider implements AiProvider {
  readonly providerId = 'vertex-ai' as const;
  readonly providerVersion = '@google/genai/3.6.1';
  private readonly client: GoogleGenAI;
  readonly configuration: Required<GeminiConfiguration>;

  constructor(configuration: GeminiConfiguration, client?: GoogleGenAI) {
    this.configuration = validateGeminiConfiguration(configuration);
    this.client = client ?? new GoogleGenAI({ vertexai: true, project: this.configuration.project, location: this.configuration.location,
      apiVersion: 'v1', httpOptions: { timeout: this.configuration.requestTimeoutMs, retryOptions: { attempts: 1 } } });
  }

  additionalInputTokenReservation(toolsEnabled: boolean): number {
    const structuredPayload = {
      responseMimeType: 'application/json', responseJsonSchema: VERTEX_RESPONSE_SCHEMA,
      ...(toolsEnabled ? { tools: [registeredTool()], toolConfig: { functionCallingConfig: { mode: FunctionCallingConfigMode.AUTO } } } : {}),
    };
    // countTokens has materially under-reported structured payloads in observed
    // Vertex runs. One token per UTF-8 byte is a conservative reservation heuristic,
    // not a provider guarantee; actual promptTokenCount is reconciled after generation.
    return Buffer.byteLength(JSON.stringify(structuredPayload), 'utf8');
  }

  /** Synthetic cognitive runner only: reserve for the exact provider-projected stage contract. */
  additionalInputTokenReservationForSchema(schema: Record<string, unknown>): number {
    return Buffer.byteLength(JSON.stringify({ responseMimeType: 'application/json', responseJsonSchema: projectVertexResponseSchema(schema) }), 'utf8');
  }

  async countTokens(contents: Content[], toolsEnabled: boolean, signal: AbortSignal): Promise<number> {
    const response = await this.client.models.countTokens({ model: this.configuration.model, contents,
      config: { systemInstruction: INSTITUTIONAL_INSTRUCTIONS, abortSignal: signal,
        generationConfig: { responseMimeType: 'application/json', responseJsonSchema: VERTEX_RESPONSE_SCHEMA },
        ...(toolsEnabled ? { tools: [registeredTool()] } : {}) } });
    if (!Number.isSafeInteger(response.totalTokens) || response.totalTokens! < 0) throw new Error('vertex_token_count_invalid');
    return response.totalTokens!;
  }

  /** Synthetic cognitive runner only; institutional inspection keeps its fixed HOM-004 response schema. */
  async countTokensWithSchema(contents: Content[], schema: Record<string, unknown>, signal: AbortSignal): Promise<number> {
    const response = await this.client.models.countTokens({ model: this.configuration.model, contents,
      config: { systemInstruction: INSTITUTIONAL_INSTRUCTIONS, abortSignal: signal,
        generationConfig: { responseMimeType: 'application/json', responseJsonSchema: projectVertexResponseSchema(schema) } } });
    if (!Number.isSafeInteger(response.totalTokens) || response.totalTokens! < 0) throw new Error('vertex_token_count_invalid');
    return response.totalTokens!;
  }

  async generate(request: AiProviderRequest): Promise<AiProviderResponse> {
    const response = await this.client.models.generateContent({ model: this.configuration.model, contents: request.contents,
      config: vertexStructuredGenerationConfig({ signal: request.signal, maxOutputTokens: request.maxOutputTokens, toolsEnabled: request.toolsEnabled }) });
    const candidate = response.candidates?.[0];
    return { ...(response.text === undefined ? {} : { text: response.text }), functionCalls: response.functionCalls ?? [],
      ...(response.modelVersion === undefined ? {} : { modelVersion: response.modelVersion }), ...(response.usageMetadata === undefined ? {} : { usage: response.usageMetadata }),
      ...(candidate?.finishReason === undefined ? {} : { finishReason: candidate.finishReason }),
      ...(candidate?.content === undefined ? {} : { candidateContent: candidate.content }),
      ...(response.usageMetadata?.promptTokenCount === undefined ? {} : { inputTokensUsed: response.usageMetadata.promptTokenCount }),
      ...(response.usageMetadata?.candidatesTokenCount === undefined || response.usageMetadata?.thoughtsTokenCount === undefined ? {} : {
        outputTokensUsed: response.usageMetadata.candidatesTokenCount + response.usageMetadata.thoughtsTokenCount,
      }),
      providerVersion: this.providerVersion };
  }

  /** Synthetic cognitive runner only; local Ajv validation remains authoritative for the unprojected schema. */
  async generateWithSchema(request: AiProviderRequest, schema: Record<string, unknown>): Promise<AiProviderResponse> {
    if (request.toolsEnabled) throw new Error('custom_schema_tool_calls_not_supported');
    const response = await this.client.models.generateContent({ model: this.configuration.model, contents: request.contents,
      config: vertexStructuredGenerationConfig({ signal: request.signal, maxOutputTokens: request.maxOutputTokens, toolsEnabled: false, responseSchema: schema }) });
    const candidate = response.candidates?.[0];
    return { ...(response.text === undefined ? {} : { text: response.text }), functionCalls: response.functionCalls ?? [],
      ...(response.modelVersion === undefined ? {} : { modelVersion: response.modelVersion }), ...(response.usageMetadata === undefined ? {} : { usage: response.usageMetadata }),
      ...(candidate?.finishReason === undefined ? {} : { finishReason: candidate.finishReason }),
      ...(candidate?.content === undefined ? {} : { candidateContent: candidate.content }),
      ...(response.usageMetadata?.promptTokenCount === undefined ? {} : { inputTokensUsed: response.usageMetadata.promptTokenCount }),
      ...(response.usageMetadata?.candidatesTokenCount === undefined || response.usageMetadata?.thoughtsTokenCount === undefined ? {} : {
        outputTokensUsed: response.usageMetadata.candidatesTokenCount + response.usageMetadata.thoughtsTokenCount,
      }), providerVersion: this.providerVersion };
  }
}
