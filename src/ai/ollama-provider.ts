import type { Content, FunctionCall } from '@google/genai';
import { createHash } from 'node:crypto';
import outputSchema from '../schemas/ai-analysis.schema.json' with { type: 'json' };
import type { AiProviderRequest, AiProviderResponse, AiProvider } from './contracts.js';
import { COMPLEMENTARY_TOOL_DECLARATION } from './vertex-provider.js';
import { loadInstitutionalInstructions } from './procedures.js';

export interface OllamaConfiguration {
  baseUrl?: string;
  model: string;
  requestTimeoutMs?: number;
  numCtx?: number;
  numThread?: number;
  numPredict?: number;
  think?: boolean;
  keepAlive?: string | number;
}

export const LIMITED_HARDWARE_EXPERIMENTAL_PROFILE = Object.freeze({ modelCandidates: ['qwen2.5-coder:1.5b', 'deepseek-coder:1.3b', 'qwen3.5:0.8b', 'qwen3.5:2b', 'qwen3.5:4b'], numCtx: 4096, numThread: 2, numPredict: 1024, timeoutMs: 600_000, keepAlive: 0, cpuOnly: true as const, homologated: false as const });
const APPROVED_OLLAMA_MODELS: Readonly<Record<string, string>> = Object.freeze({});

export function isCognitivelyHomologatedOllamaModel(model: string, digest: string): boolean {
  return /^[a-z0-9][a-z0-9._:-]{0,127}$/.test(model) && /^[a-f0-9]{64}$/.test(digest) && APPROVED_OLLAMA_MODELS[model] === digest;
}

export function validateOllamaConfiguration(input: OllamaConfiguration): Required<OllamaConfiguration> {
  const config = { baseUrl: 'http://127.0.0.1:11434', requestTimeoutMs: 600_000, numCtx: 4096, numThread: 2, numPredict: 1024, think: false, keepAlive: 0, ...input };
  const url = new URL(config.baseUrl);
  if (url.protocol !== 'http:' || !['127.0.0.1', 'localhost', '[::1]', '::1'].includes(url.hostname) || url.username || url.password || url.pathname !== '/' || url.search || url.hash) throw new TypeError('ollama_endpoint_must_be_loopback_http');
  if (!/^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,127}$/.test(config.model) || config.requestTimeoutMs < 1_000 || config.requestTimeoutMs > 1_800_000 || config.numCtx < 1024 || config.numCtx > 131_072 || config.numThread < 1 || config.numThread > 64 || config.numPredict < 128 || config.numPredict > 16_384 || !(typeof config.keepAlive === 'number' && config.keepAlive >= 0 && config.keepAlive <= 3600 || typeof config.keepAlive === 'string' && /^\d+[smh]$/.test(config.keepAlive))) throw new TypeError('ollama_configuration_out_of_range');
  return config;
}

function toolSchema() {
  return { type: 'function', function: { name: COMPLEMENTARY_TOOL_DECLARATION.name, description: COMPLEMENTARY_TOOL_DECLARATION.description,
    parameters: COMPLEMENTARY_TOOL_DECLARATION.parametersJsonSchema } };
}

function structuredOutputSchema(toolsEnabled: boolean): Record<string, unknown> {
  if (!toolsEnabled) return outputSchema as Record<string, unknown>;
  const schema = structuredClone(outputSchema) as Record<string, unknown>;
  const properties = schema.properties as Record<string, unknown>;
  properties.toolRequests = { type: 'array', maxItems: 4, items: { type: 'object', additionalProperties: false, required: ['name', 'arguments'], properties: {
    name: { type: 'string', enum: ['request_complementary_analysis'] }, arguments: COMPLEMENTARY_TOOL_DECLARATION.parametersJsonSchema,
  } } };
  return schema;
}

function ollamaMessages(contents: Content[]): Array<Record<string, unknown>> {
  const messages: Array<Record<string, unknown>> = [];
  for (const content of contents) {
    const parts = content.parts ?? [];
    const text = parts.flatMap(part => part.text ? [part.text] : []).join('\n');
    const functionCalls = parts.flatMap(part => part.functionCall?.name ? [{ type: 'function', function: { name: part.functionCall.name, arguments: part.functionCall.args ?? {} } }] : []);
    const functionResponses = parts.flatMap(part => part.functionResponse ? [part.functionResponse] : []);
    if (functionResponses.length) {
      for (const item of functionResponses) messages.push({ role: 'tool', tool_name: item.name, content: JSON.stringify(item.response ?? {}) });
    } else messages.push({ role: content.role === 'model' ? 'assistant' : 'user', content: text, ...(functionCalls.length ? { tool_calls: functionCalls } : {}) });
  }
  return messages;
}

export class OllamaProvider implements AiProvider {
  readonly providerId = 'ollama' as const;
  readonly modelId: string;
  readonly institutionalEligible = false;
  readonly configurationFingerprint: string;
  private readonly configuration: Required<OllamaConfiguration>;
  private identity: { serverVersion: string; model: string; digest: string } | undefined;
  private identityPromise: Promise<{ serverVersion: string; model: string; digest: string }> | undefined;
  get providerVersion(): string | undefined { return this.identity?.serverVersion; }
  get modelDigest(): string | undefined { return this.identity?.digest; }
  constructor(configuration: OllamaConfiguration) {
    this.configuration = validateOllamaConfiguration(configuration); this.modelId = this.configuration.model;
    this.configurationFingerprint = createHash('sha256').update(JSON.stringify(this.configuration)).digest('hex');
  }

  async probeIdentity(signal: AbortSignal = AbortSignal.timeout(this.configuration.requestTimeoutMs)): Promise<{ serverVersion: string; model: string; digest: string }> {
    if (this.identity) return this.identity;
    if (this.identityPromise) return this.identityPromise;
    this.identityPromise = this.fetchIdentity(signal);
    try { this.identity = await this.identityPromise; return this.identity; }
    finally { this.identityPromise = undefined; }
  }

  async prepare(signal: AbortSignal): Promise<void> { await this.probeIdentity(signal); }

  private async fetchIdentity(signal: AbortSignal): Promise<{ serverVersion: string; model: string; digest: string }> {
    const getJson = async (path: string) => {
      const response = await fetch(`${this.configuration.baseUrl}${path}`, { redirect: 'error', signal });
      if (!response.ok) throw new Error('ollama_identity_probe_failed');
      return response.json() as Promise<Record<string, unknown>>;
    };
    const [version, tags] = await Promise.all([getJson('/api/version'), getJson('/api/tags')]);
    const serverVersion = version.version;
    const models = tags.models;
    if (typeof serverVersion !== 'string' || !Array.isArray(models)) throw new Error('ollama_identity_response_invalid');
    const found = models.find(item => item && typeof item === 'object' && ((item as Record<string, unknown>).name === this.modelId || (item as Record<string, unknown>).model === this.modelId)) as Record<string, unknown> | undefined;
    if (!found || typeof found.digest !== 'string' || !/^[a-f0-9]{64}$/.test(found.digest)) throw new Error('ollama_model_not_installed_or_digest_unavailable');
    return { serverVersion, model: this.modelId, digest: found.digest };
  }

  async countTokens(contents: Content[], toolsEnabled: boolean, signal: AbortSignal, maxOutputTokens = this.configuration.numPredict): Promise<number> {
    if (signal.aborted) throw new Error('ollama_request_aborted');
    const payload = { model: this.configuration.model, messages: [{ role: 'system', content: loadInstitutionalInstructions().content }, ...ollamaMessages(contents)],
      stream: false, format: structuredOutputSchema(toolsEnabled), ...(toolsEnabled ? { tools: [toolSchema()] } : {}),
      options: { num_ctx: this.configuration.numCtx, num_thread: this.configuration.numThread,
        num_predict: Math.min(this.configuration.numPredict, maxOutputTokens), num_gpu: 0 }, keep_alive: this.configuration.keepAlive };
    // Byte-based estimates are intentionally conservative; the runtime-reported prompt count is checked again after inference.
    const estimatedInputTokens = Math.ceil(Buffer.byteLength(JSON.stringify(payload), 'utf8') / 2);
    const outputReserve = Math.min(this.configuration.numPredict, maxOutputTokens);
    if (estimatedInputTokens + outputReserve > this.configuration.numCtx) throw new Error('provider_context_exceeded');
    return estimatedInputTokens;
  }

  async generate(request: AiProviderRequest): Promise<AiProviderResponse> {
    await this.prepare(request.signal);
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(new Error('ollama_request_timeout')), this.configuration.requestTimeoutMs);
    const abort = () => controller.abort(request.signal.reason);
    request.signal.addEventListener('abort', abort, { once: true });
    try {
      const response = await fetch(`${this.configuration.baseUrl}/api/chat`, { method: 'POST', redirect: 'error', signal: controller.signal,
        headers: { 'content-type': 'application/json' }, body: JSON.stringify({ model: this.configuration.model,
          messages: [{ role: 'system', content: loadInstitutionalInstructions().content }, ...ollamaMessages(request.contents)],
          stream: false, format: structuredOutputSchema(request.toolsEnabled), ...(request.toolsEnabled ? { tools: [toolSchema()] } : {}),
          options: { num_ctx: this.configuration.numCtx, num_thread: this.configuration.numThread, num_predict: Math.min(this.configuration.numPredict, request.maxOutputTokens), num_gpu: 0 },
          ...(this.configuration.think ? { think: true } : {}), keep_alive: this.configuration.keepAlive }) });
      if (!response.ok) throw Object.assign(new Error('ollama_provider_http_error'), { status: response.status });
      const result = await response.json() as { model?: string; message?: { content?: string; tool_calls?: Array<{ function?: { name?: string; arguments?: unknown } }> }; prompt_eval_count?: number; eval_count?: number };
      const outputReserve = Math.min(this.configuration.numPredict, request.maxOutputTokens);
      if (!result.message || typeof result.message.content !== 'string' || result.message.content.length > 512 * 1024
        || !Number.isSafeInteger(result.prompt_eval_count) || result.prompt_eval_count! < 0
        || result.prompt_eval_count! + outputReserve > this.configuration.numCtx) throw new Error('provider_context_exceeded');
      let text = result.message.content;
      let structuredCalls: FunctionCall[] = [];
      try {
        const parsed = JSON.parse(text) as { toolRequests?: Array<{ name: string; arguments: Record<string, unknown> }> };
        if (Array.isArray(parsed.toolRequests)) {
          structuredCalls = parsed.toolRequests.map(call => ({ name: call.name, args: call.arguments }));
          delete parsed.toolRequests;
          text = JSON.stringify(parsed);
        }
      } catch { /* Malformed JSON is returned to the common contract validator. */ }
      const nativeCalls: FunctionCall[] = (result.message.tool_calls ?? []).flatMap(item => item.function?.name ? [{ name: item.function.name, args: item.function.arguments as Record<string, unknown> }] : []);
      const functionCalls = nativeCalls.length ? nativeCalls : structuredCalls;
      return { text, functionCalls, modelVersion: result.model ?? this.modelId,
        ...(this.identity ? { providerVersion: this.identity.serverVersion, modelDigest: this.identity.digest } : {}),
        ...(result.prompt_eval_count === undefined ? {} : { inputTokensUsed: result.prompt_eval_count }),
        ...(result.eval_count === undefined ? {} : { outputTokensUsed: result.eval_count }),
        ...(functionCalls.length ? { candidateContent: { role: 'model', parts: [{ text }, ...functionCalls.map(functionCall => ({ functionCall }))] } } : {}) };
    } catch (error) {
      if (controller.signal.aborted) throw Object.assign(new Error('ollama_timeout_or_cancelled'), { code: 'ETIMEDOUT' });
      throw error;
    } finally { clearTimeout(timeout); request.signal.removeEventListener('abort', abort); }
  }
}
