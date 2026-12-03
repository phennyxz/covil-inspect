import { performance } from 'node:perf_hooks';
import { APPROVED_GEMINI_MODELS, type GeminiConfiguration, type AiBudgetSnapshot } from './contracts.js';

export class AiInspectionBudget {
  readonly startedAt = performance.now();
  readonly deadlineSignal: AbortSignal;
  private countRequests = 0;
  private generationCalls = 0;
  private retries = 0;
  private inputTokens = 0;
  private inputTokensConfirmed = 0;
  private inputUsageReports = 0;
  private outputTokens = 0;
  private outputUsageReports = 0;
  private lastInputReservation = 0;
  private readonly outputReservations: Array<{ tokens: number; provider: 'vertex-ai' | 'ollama'; outputRate: number }> = [];
  private complementary = 0;
  private activeProvider: 'vertex-ai' | 'ollama' = 'vertex-ai';
  private activeInputUsdPerMillion: number;
  private activeOutputUsdPerMillion: number;
  private readonly modelRates: { inputUsdPerMillionTokens: number; outputUsdPerMillionTokens: number };
  private readonly providerCosts: Record<'vertex-ai' | 'ollama', { input: number; output: number }> = { 'vertex-ai': { input: 0, output: 0 }, ollama: { input: 0, output: 0 } };
  private readonly limits: Required<Pick<GeminiConfiguration, 'requestTimeoutMs' | 'maxWallMs' | 'maxInputTokens' | 'maxOutputTokens' | 'maxTotalOutputTokens' | 'maxGenerationCalls' | 'maxRetries' | 'maxComplementaryAnalyses' | 'maxEstimatedCostUsd'>>;

  constructor(config: GeminiConfiguration) {
    this.limits = config as typeof this.limits;
    const modelRates = APPROVED_GEMINI_MODELS[config.model as keyof typeof APPROVED_GEMINI_MODELS];
    if (!modelRates) throw new TypeError('unsupported_or_preview_model_id');
    const rates = config.location === 'global' ? modelRates.global : modelRates.regional;
    this.modelRates = rates;
    this.activeInputUsdPerMillion = rates.inputUsdPerMillionTokens;
    this.activeOutputUsdPerMillion = rates.outputUsdPerMillionTokens;
    this.deadlineSignal = AbortSignal.timeout(this.limits.maxWallMs);
  }

  check(signal?: AbortSignal): void {
    if (signal?.aborted || this.deadlineSignal.aborted) throw new Error('gemini_wall_budget_exhausted');
  }

  beginTokenCount(signal?: AbortSignal): void {
    this.check(signal);
    if (this.countRequests >= this.limits.maxGenerationCalls + this.limits.maxRetries) throw new Error('gemini_request_budget_exhausted');
    this.countRequests++;
  }

  useProvider(provider: 'vertex-ai' | 'ollama'): void {
    this.activeProvider = provider;
    if (provider === 'ollama') { this.activeInputUsdPerMillion = 0; this.activeOutputUsdPerMillion = 0; return; }
    const configModel = this.modelRates;
    this.activeInputUsdPerMillion = configModel.inputUsdPerMillionTokens;
    this.activeOutputUsdPerMillion = configModel.outputUsdPerMillionTokens;
  }

  beginGeneration(inputTokens: number, signal?: AbortSignal, requestedOutputTokens?: number): void {
    this.check(signal);
    if (!Number.isSafeInteger(inputTokens) || inputTokens < 0 || inputTokens > this.limits.maxInputTokens - this.inputTokens) throw new Error('gemini_input_token_budget_exhausted');
    if (this.generationCalls >= this.limits.maxGenerationCalls + this.limits.maxRetries) throw new Error('gemini_generation_budget_exhausted');
    const alreadyReservedOutput = this.outputReservations.reduce((sum, item) => sum + item.tokens, 0);
    if (requestedOutputTokens !== undefined && (!Number.isSafeInteger(requestedOutputTokens) || requestedOutputTokens < 256 || requestedOutputTokens > this.limits.maxOutputTokens)) throw new Error('gemini_output_token_budget_exhausted');
    const projectedOutput = Math.min(requestedOutputTokens ?? this.limits.maxOutputTokens, this.limits.maxTotalOutputTokens - this.outputTokens - alreadyReservedOutput);
    if (projectedOutput < 256) throw new Error('gemini_output_token_budget_exhausted');
    const reservedOutputCost = this.outputReservations.reduce((sum, item) => sum + item.tokens * item.outputRate / 1_000_000, 0);
    const knownCost = Object.values(this.providerCosts).reduce((sum, item) => sum + item.input + item.output, 0);
    const projectedCost = knownCost + reservedOutputCost + (inputTokens * this.activeInputUsdPerMillion + projectedOutput * this.activeOutputUsdPerMillion) / 1_000_000;
    if (projectedCost > this.limits.maxEstimatedCostUsd) throw new Error('gemini_cost_budget_exhausted');
    this.inputTokens += inputTokens;
    this.lastInputReservation = inputTokens;
    this.providerCosts[this.activeProvider].input += inputTokens * this.activeInputUsdPerMillion / 1_000_000;
    this.generationCalls++;
    // Reserve the per-call maximum. A failed/timeout request may still be billable;
    // retain its reservation across retries instead of undercounting worst-case cost.
    this.outputReservations.push({ tokens: projectedOutput, provider: this.activeProvider, outputRate: this.activeOutputUsdPerMillion });
  }

  beginRetry(): void {
    if (this.retries >= this.limits.maxRetries) throw new Error('gemini_retry_budget_exhausted');
    this.retries++;
  }

  recordOutput(tokens: number | undefined): void {
    const reservation = this.outputReservations.at(-1);
    if (reservation === undefined) throw new Error('gemini_output_token_budget_exhausted');
    // Missing provider usage is unknown, not zero. Keep the worst-case reservation.
    if (tokens === undefined) return;
    if (!Number.isSafeInteger(tokens) || tokens < 0 || tokens > reservation.tokens) throw new Error('gemini_output_token_budget_exhausted');
    this.outputReservations.pop();
    this.outputTokens += tokens;
    this.outputUsageReports++;
    this.providerCosts[reservation.provider].output += tokens * reservation.outputRate / 1_000_000;
  }

  reconcileInputUsage(actualTokens: number): void {
    if (!Number.isSafeInteger(actualTokens) || actualTokens < 0) throw new Error('provider_input_usage_invalid');
    this.inputUsageReports++;
    this.inputTokensConfirmed += actualTokens;
    if (actualTokens <= this.lastInputReservation) return;
    const additional = actualTokens - this.lastInputReservation;
    this.inputTokens += additional;
    this.lastInputReservation = actualTokens;
    this.providerCosts[this.activeProvider].input += additional * this.activeInputUsdPerMillion / 1_000_000;
    if (this.inputTokens > this.limits.maxInputTokens) throw new Error('provider_input_token_budget_exhausted_after_reconciliation');
    const reservedOutputCost = this.outputReservations.reduce((sum, item) => sum + item.tokens * item.outputRate / 1_000_000, 0);
    const knownCost = Object.values(this.providerCosts).reduce((sum, item) => sum + item.input + item.output, 0);
    const projectedCost = knownCost + reservedOutputCost;
    if (projectedCost > this.limits.maxEstimatedCostUsd) throw new Error('provider_cost_budget_exhausted_after_reconciliation');
  }

  claimComplementary(signal?: AbortSignal): void {
    this.check(signal);
    if (this.complementary >= this.limits.maxComplementaryAnalyses) throw new Error('gemini_complementary_analysis_budget_exhausted');
    this.complementary++;
  }

  get maxOutputTokensPerCall(): number { return this.outputReservations.at(-1)?.tokens ?? 0; }
  get generationLimitReached(): boolean { return this.generationCalls >= this.limits.maxGenerationCalls + this.limits.maxRetries; }

  snapshot() {
    const estimatedCostByProvider = { 'vertex-ai': this.providerCosts['vertex-ai'].input + this.providerCosts['vertex-ai'].output
      + this.outputReservations.filter(item => item.provider === 'vertex-ai').reduce((sum, item) => sum + item.tokens * item.outputRate / 1_000_000, 0),
    ollama: this.providerCosts.ollama.input + this.providerCosts.ollama.output };
    const estimatedCostUsd = estimatedCostByProvider['vertex-ai'] + estimatedCostByProvider.ollama;
    return { elapsedMs: performance.now() - this.startedAt, countTokenRequests: this.countRequests, generationCalls: this.generationCalls, retryAttempts: this.retries,
      inputTokens: this.inputTokens, inputTokensConfirmed: this.inputTokensConfirmed,
      inputUsageState: this.usageState(this.inputUsageReports), outputTokens: this.outputTokens,
      outputUsageState: this.usageState(this.outputUsageReports), complementaryAnalyses: this.complementary, maxWallMs: this.limits.maxWallMs,
      maxInputTokens: this.limits.maxInputTokens, maxOutputTokensPerCall: this.limits.maxOutputTokens, maxTotalOutputTokens: this.limits.maxTotalOutputTokens,
      maxGenerationCalls: this.limits.maxGenerationCalls,
      maxComplementaryAnalyses: this.limits.maxComplementaryAnalyses, estimatedCostUsd, estimatedCostByProvider, maxEstimatedCostUsd: this.limits.maxEstimatedCostUsd,
      inputUsdPerMillionTokens: this.activeInputUsdPerMillion, outputUsdPerMillionTokens: this.activeOutputUsdPerMillion } satisfies AiBudgetSnapshot;
  }

  private usageState(reports: number): 'not_started' | 'complete' | 'partial' | 'unavailable' {
    if (this.generationCalls === 0) return 'not_started';
    if (reports === this.generationCalls) return 'complete';
    if (reports > 0) return 'partial';
    return 'unavailable';
  }
}

/** Compatibility alias retained for existing HOM-004 callers. */
export { AiInspectionBudget as GeminiInspectionBudget };
