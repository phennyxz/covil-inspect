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
  headersTimeoutMs?: number;
  inactivityTimeoutMs?: number;
  numCtx?: number;
  numThread?: number;
  numGpu?: number;
  numPredict?: number;
  think?: boolean;
  keepAlive?: string | number;
}

export const LIMITED_HARDWARE_EXPERIMENTAL_PROFILE = Object.freeze({ modelCandidates: ['qwen2.5-coder:1.5b', 'deepseek-coder:1.3b', 'qwen3.5:0.8b', 'qwen3.5:2b', 'qwen3.5:4b'], numCtx: 4096, numThread: 2, numGpu: 0, numPredict: 1024, headersTimeoutMs: 30_000, inactivityTimeoutMs: 120_000, timeoutMs: 600_000, keepAlive: 0, homologated: false as const });
const APPROVED_OLLAMA_MODELS: Readonly<Record<string, string>> = Object.freeze({});

export function isCognitivelyHomologatedOllamaModel(model: string, digest: string): boolean {
  return /^[a-z0-9][a-z0-9._:-]{0,127}$/.test(model) && /^[a-f0-9]{64}$/.test(digest) && APPROVED_OLLAMA_MODELS[model] === digest;
}

export function validateOllamaConfiguration(input: OllamaConfiguration): Required<OllamaConfiguration> {
  const config = { baseUrl: 'http://127.0.0.1:11434', requestTimeoutMs: 600_000, headersTimeoutMs: 30_000, inactivityTimeoutMs: 120_000, numCtx: 4096, numThread: 2, numGpu: 0, numPredict: 1024, think: false, keepAlive: 0, ...input };
  const url = new URL(config.baseUrl);
  if (url.protocol !== 'http:' || !['127.0.0.1', 'localhost', '[::1]', '::1'].includes(url.hostname) || url.username || url.password || url.pathname !== '/' || url.search || url.hash) throw new TypeError('ollama_endpoint_must_be_loopback_http');
  if (!/^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,127}$/.test(config.model) || config.requestTimeoutMs < 1_000 || config.requestTimeoutMs > 1_800_000 || config.headersTimeoutMs < 1_000 || config.headersTimeoutMs > config.requestTimeoutMs || config.inactivityTimeoutMs < 1_000 || config.inactivityTimeoutMs > config.requestTimeoutMs || config.numCtx < 1024 || config.numCtx > 131_072 || config.numThread < 1 || config.numThread > 64 || !Number.isSafeInteger(config.numGpu) || config.numGpu < -1 || config.numGpu > 1024 || config.numPredict < 128 || config.numPredict > 16_384 || !(typeof config.keepAlive === 'number' && config.keepAlive >= 0 && config.keepAlive <= 3600 || typeof config.keepAlive === 'string' && /^\d+[smh]$/.test(config.keepAlive))) throw new TypeError('ollama_configuration_out_of_range');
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
    return this.estimateTokens(contents, structuredOutputSchema(toolsEnabled), signal, maxOutputTokens, toolsEnabled ? [toolSchema()] : undefined);
  }

  /** Synthetic cognitive runner only: count using the exact intermediate contract sent to Ollama. */
  async countTokensWithSchema(contents: Content[], schema: Record<string, unknown>, signal: AbortSignal, maxOutputTokens = this.configuration.numPredict): Promise<number> {
    return this.estimateTokens(contents, schema, signal, maxOutputTokens, undefined);
  }

  private async estimateTokens(contents: Content[], schema: Record<string, unknown>, signal: AbortSignal, maxOutputTokens: number, tools?: Record<string, unknown>[]): Promise<number> {
    if (signal.aborted) throw new Error('ollama_request_aborted');
    const payload = { model: this.configuration.model, messages: [{ role: 'system', content: loadInstitutionalInstructions().content }, ...ollamaMessages(contents)],
      stream: true, format: schema, ...(tools ? { tools } : {}),
      options: { num_ctx: this.configuration.numCtx, num_thread: this.configuration.numThread,
        num_predict: Math.min(this.configuration.numPredict, maxOutputTokens), num_gpu: this.configuration.numGpu }, keep_alive: this.configuration.keepAlive };
    // Byte-based estimates are intentionally conservative; the runtime-reported prompt count is checked again after inference.
    const estimatedInputTokens = Math.ceil(Buffer.byteLength(JSON.stringify(payload), 'utf8') / 2);
    const outputReserve = Math.min(this.configuration.numPredict, maxOutputTokens);
    if (estimatedInputTokens + outputReserve > this.configuration.numCtx) throw new Error('provider_context_exceeded');
    return estimatedInputTokens;
  }

  async generate(request: AiProviderRequest): Promise<AiProviderResponse> {
    return this.generateUsingSchema(request, structuredOutputSchema(request.toolsEnabled));
  }

  /** Synthetic cognitive runner only; production AiProvider calls retain the institutional schema. */
  async generateWithSchema(request: AiProviderRequest, schema: Record<string, unknown>): Promise<AiProviderResponse> {
    if (request.toolsEnabled) throw new Error('custom_schema_tool_calls_not_supported');
    return this.generateUsingSchema(request, schema);
  }

  private async generateUsingSchema(request: AiProviderRequest, schema: Record<string, unknown>): Promise<AiProviderResponse> {
    await this.prepare(request.signal);
    const controller = new AbortController();
    const startedAt = Date.now();
    let abortReason: 'ollama_headers_timeout' | 'ollama_inactivity_timeout' | 'ollama_total_timeout' | 'ollama_shared_budget_exhausted' | 'ollama_cancelled' | undefined;
    const abortWith = (reason: typeof abortReason) => {
      if (controller.signal.aborted) return;
      abortReason = reason; controller.abort(new Error(reason));
      if (cancelStream) void cancelStream();
    };
    const totalTimer = setTimeout(() => abortWith('ollama_total_timeout'), this.configuration.requestTimeoutMs);
    const headersTimer = setTimeout(() => abortWith('ollama_headers_timeout'), Math.min(this.configuration.headersTimeoutMs, this.configuration.requestTimeoutMs));
    let inactivityTimer: NodeJS.Timeout | undefined;
    let cancelStream: (() => Promise<void>) | undefined;
    const armInactivityTimer = () => {
      if (inactivityTimer) clearTimeout(inactivityTimer);
      inactivityTimer = setTimeout(() => abortWith('ollama_inactivity_timeout'), this.configuration.inactivityTimeoutMs);
    };
    const abort = () => abortWith(request.signal.reason instanceof Error && request.signal.reason.name === 'TimeoutError' ? 'ollama_shared_budget_exhausted' : 'ollama_cancelled');
    request.signal.addEventListener('abort', abort, { once: true });
    if (request.signal.aborted) abort();
    try {
      const response = await fetch(`${this.configuration.baseUrl}/api/chat`, { method: 'POST', redirect: 'error', signal: controller.signal,
        headers: { 'content-type': 'application/json' }, body: JSON.stringify({ model: this.configuration.model,
          messages: [{ role: 'system', content: loadInstitutionalInstructions().content }, ...ollamaMessages(request.contents)],
          stream: true, format: schema, ...(request.toolsEnabled ? { tools: [toolSchema()] } : {}),
          options: { num_ctx: this.configuration.numCtx, num_thread: this.configuration.numThread, num_predict: Math.min(this.configuration.numPredict, request.maxOutputTokens), num_gpu: this.configuration.numGpu },
          ...(this.configuration.think ? { think: true } : {}), keep_alive: this.configuration.keepAlive }) });
      clearTimeout(headersTimer);
      if (!response.ok) {
        await response.body?.cancel().catch(() => undefined);
        throw Object.assign(new Error(`ollama_provider_http_error:${response.status}`), { status: response.status, code: `ollama_http_${response.status}` });
      }
      if (!response.body) throw new Error('ollama_stream_body_missing');
      const reader = response.body.getReader();
      cancelStream = async () => { try { await reader.cancel(); } catch { /* Best-effort cancellation on parser/transport failure. */ } };
      const decoder = new TextDecoder('utf-8', { fatal: true });
      let pending = '';
      let totalBytes = 0;
      let done = false;
      let model: string | undefined;
      let promptEvalCount: number | undefined;
      let evalCount: number | undefined;
      let content = '';
      const toolParts: Array<{ name: string; arguments: Record<string, unknown>; rawArguments: string }> = [];
      const maxStreamBytes = 1024 * 1024;
      const consumeLine = (line: string) => {
        if (!line.trim()) return;
        let event: Record<string, unknown>;
        try { event = JSON.parse(line) as Record<string, unknown>; } catch { throw new Error('ollama_stream_event_invalid'); }
        if (!event || typeof event !== 'object' || Array.isArray(event)) throw new Error('ollama_stream_event_invalid');
        if (typeof event.error === 'string') throw new Error('ollama_stream_error');
        if (done) throw new Error('ollama_stream_data_after_terminal');
        if (typeof event.model === 'string') model = event.model;
        const message = event.message;
        if (message !== undefined) {
          if (!message || typeof message !== 'object' || Array.isArray(message)) throw new Error('ollama_stream_message_invalid');
          const item = message as Record<string, unknown>;
          if (item.content !== undefined) {
            if (typeof item.content !== 'string') throw new Error('ollama_stream_content_invalid');
            content += item.content;
            if (Buffer.byteLength(content) > 512 * 1024) throw new Error('ollama_output_limit_exceeded');
          }
          if (item.tool_calls !== undefined) {
            if (!Array.isArray(item.tool_calls) || item.tool_calls.length > 4) throw new Error('ollama_tool_call_limit_exceeded');
            for (let i = 0; i < item.tool_calls.length; i++) {
              const call = item.tool_calls[i] as { function?: { name?: unknown; arguments?: unknown } };
              const fn = call?.function;
              if (!fn || (fn.name !== undefined && typeof fn.name !== 'string')) throw new Error('ollama_tool_call_invalid');
              const target = toolParts[i] ?? { name: '', arguments: {}, rawArguments: '' };
              if (typeof fn.name === 'string' && fn.name !== target.name) {
                if (!target.name || fn.name.startsWith(target.name)) target.name = fn.name;
                else if (target.name.startsWith(fn.name)) { /* A repeated prefix chunk is already represented. */ }
                else throw new Error('ollama_tool_name_fragment_invalid');
              }
              if (fn.arguments !== undefined) {
                if (typeof fn.arguments === 'string') target.rawArguments += fn.arguments;
                else if (fn.arguments && typeof fn.arguments === 'object' && !Array.isArray(fn.arguments)) Object.assign(target.arguments, fn.arguments);
                else throw new Error('ollama_tool_arguments_invalid');
              }
              toolParts[i] = target;
            }
          }
        }
        if (event.done === true) {
          if (done) throw new Error('ollama_stream_terminal_duplicate');
          done = true;
          if (Number.isSafeInteger(event.prompt_eval_count) && (event.prompt_eval_count as number) >= 0) promptEvalCount = event.prompt_eval_count as number;
          if (Number.isSafeInteger(event.eval_count) && (event.eval_count as number) >= 0) evalCount = event.eval_count as number;
          if (typeof event.model === 'string') model = event.model;
        } else if (event.done !== false && event.done !== undefined) throw new Error('ollama_stream_done_invalid');
        try { request.onProgress?.({ elapsedMs: Date.now() - startedAt,
          ...(promptEvalCount !== undefined ? { inputTokens: promptEvalCount } : {}), ...(evalCount !== undefined ? { outputTokens: evalCount } : {}) }); } catch { /* Diagnostics must not interrupt inference. */ }
      };
      armInactivityTimer();
      while (true) {
        const { value, done: streamEnded } = await reader.read();
        if (streamEnded) break;
        armInactivityTimer();
        totalBytes += value.byteLength;
        if (totalBytes > maxStreamBytes) throw new Error('ollama_output_limit_exceeded');
        pending += decoder.decode(value, { stream: true });
        let newline: number;
        while ((newline = pending.indexOf('\n')) >= 0) {
          const line = pending.slice(0, newline);
          pending = pending.slice(newline + 1);
          consumeLine(line);
        }
        if (Buffer.byteLength(pending) > 64 * 1024) throw new Error('ollama_stream_line_limit_exceeded');
      }
      pending += decoder.decode();
      if (pending.trim()) consumeLine(pending);
      if (!done) throw new Error('ollama_stream_incomplete');
      if (!Number.isSafeInteger(promptEvalCount) || !Number.isSafeInteger(evalCount)) throw new Error('ollama_stream_metrics_missing');
      if (!model || model !== this.configuration.model) throw new Error('ollama_stream_model_mismatch');
      const outputReserve = Math.min(this.configuration.numPredict, request.maxOutputTokens);
      if (promptEvalCount! + outputReserve > this.configuration.numCtx) throw new Error('provider_context_exceeded');
      if (evalCount! > outputReserve || evalCount! > this.configuration.numPredict) throw new Error('ollama_output_token_limit_exceeded');
      let text = content;
      let structuredCalls: FunctionCall[] = [];
      try {
        const parsed = JSON.parse(text) as { toolRequests?: Array<{ name: string; arguments: Record<string, unknown> }> };
        if (Array.isArray(parsed.toolRequests)) {
          structuredCalls = parsed.toolRequests.map(call => ({ name: call.name, args: call.arguments }));
          delete parsed.toolRequests;
          text = JSON.stringify(parsed);
        }
      } catch { /* Malformed JSON is returned to the common contract validator. */ }
      const nativeCalls: FunctionCall[] = toolParts.flatMap(item => {
        if (!item.name) throw new Error('ollama_tool_name_missing');
        if (item.rawArguments) {
          const parsed = JSON.parse(item.rawArguments) as unknown;
          if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('ollama_tool_arguments_invalid');
          Object.assign(item.arguments, parsed);
        }
        if (!Object.keys(item.arguments).length) throw new Error('ollama_tool_arguments_missing');
        return [{ name: item.name, args: item.arguments }];
      });
      const functionCalls = nativeCalls.length ? nativeCalls : structuredCalls;
      return { text, functionCalls, modelVersion: model,
        ...(this.identity ? { providerVersion: this.identity.serverVersion, modelDigest: this.identity.digest } : {}),
        inputTokensUsed: promptEvalCount!, outputTokensUsed: evalCount!,
        ...(functionCalls.length ? { candidateContent: { role: 'model', parts: [{ text }, ...functionCalls.map(functionCall => ({ functionCall }))] } } : {}) };
    } catch (error) {
      if (controller.signal.aborted) throw Object.assign(new Error(abortReason ?? 'ollama_cancelled'), { code: abortReason ?? 'ollama_cancelled' });
      throw error;
    } finally {
      clearTimeout(totalTimer); clearTimeout(headersTimer); if (inactivityTimer) clearTimeout(inactivityTimer);
      request.signal.removeEventListener('abort', abort);
      if (cancelStream) await cancelStream();
    }
  }
}
