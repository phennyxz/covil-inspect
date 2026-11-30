import { performance } from 'node:perf_hooks';
import { APPROVED_GEMINI_MODELS, type GeminiConfiguration, type AiBudgetSnapshot } from './contracts.js';

export class GeminiInspectionBudget {
  readonly startedAt = performance.now();
  readonly deadlineSignal: AbortSignal;
  private countRequests = 0;
  private generationCalls = 0;
  private retries = 0;
  private inputTokens = 0;
  private outputTokens = 0;
  private readonly outputReservations: number[] = [];
  private complementary = 0;
  private readonly inputUsdPerMillion: number;
  private readonly outputUsdPerMillion: number;
  private readonly limits: Required<Pick<GeminiConfiguration, 'requestTimeoutMs' | 'maxWallMs' | 'maxInputTokens' | 'maxOutputTokens' | 'maxTotalOutputTokens' | 'maxGenerationCalls' | 'maxRetries' | 'maxComplementaryAnalyses' | 'maxEstimatedCostUsd'>>;

  constructor(config: GeminiConfiguration) {
    this.limits = config as typeof this.limits;
    const modelRates = APPROVED_GEMINI_MODELS[config.model as keyof typeof APPROVED_GEMINI_MODELS];
    if (!modelRates) throw new TypeError('unsupported_or_preview_model_id');
    const rates = config.location === 'global' ? modelRates.global : modelRates.regional;
    this.inputUsdPerMillion = rates.inputUsdPerMillionTokens;
    this.outputUsdPerMillion = rates.outputUsdPerMillionTokens;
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

  beginGeneration(inputTokens: number, signal?: AbortSignal): void {
    this.check(signal);
    if (!Number.isSafeInteger(inputTokens) || inputTokens < 0 || inputTokens > this.limits.maxInputTokens - this.inputTokens) throw new Error('gemini_input_token_budget_exhausted');
    if (this.generationCalls >= this.limits.maxGenerationCalls + this.limits.maxRetries) throw new Error('gemini_generation_budget_exhausted');
    const alreadyReservedOutput = this.outputReservations.reduce((sum, tokens) => sum + tokens, 0);
    const projectedOutput = Math.min(this.limits.maxOutputTokens, this.limits.maxTotalOutputTokens - this.outputTokens - alreadyReservedOutput);
    if (projectedOutput < 256) throw new Error('gemini_output_token_budget_exhausted');
    const projectedCost = ((this.inputTokens + inputTokens) * this.inputUsdPerMillion + (this.outputTokens + alreadyReservedOutput + projectedOutput) * this.outputUsdPerMillion) / 1_000_000;
    if (projectedCost > this.limits.maxEstimatedCostUsd) throw new Error('gemini_cost_budget_exhausted');
    this.inputTokens += inputTokens;
    this.generationCalls++;
    // Reserve the per-call maximum. A failed/timeout request may still be billable;
    // retain its reservation across retries instead of undercounting worst-case cost.
    this.outputReservations.push(projectedOutput);
  }

  beginRetry(): void {
    if (this.retries >= this.limits.maxRetries) throw new Error('gemini_retry_budget_exhausted');
    this.retries++;
  }

  recordOutput(tokens: number): void {
    const reservation = this.outputReservations.at(-1);
    if (reservation === undefined || !Number.isSafeInteger(tokens) || tokens < 0 || tokens > reservation) throw new Error('gemini_output_token_budget_exhausted');
    this.outputReservations.pop();
    this.outputTokens += tokens;
  }

  claimComplementary(signal?: AbortSignal): void {
    this.check(signal);
    if (this.complementary >= this.limits.maxComplementaryAnalyses) throw new Error('gemini_complementary_analysis_budget_exhausted');
    this.complementary++;
  }

  get maxOutputTokensPerCall(): number { return this.outputReservations.at(-1) ?? 0; }
  get generationLimitReached(): boolean { return this.generationCalls >= this.limits.maxGenerationCalls + this.limits.maxRetries; }

  snapshot() {
    const reservedOutput = this.outputReservations.reduce((sum, tokens) => sum + tokens, 0);
    const estimatedCostUsd = (this.inputTokens * this.inputUsdPerMillion + (this.outputTokens + reservedOutput) * this.outputUsdPerMillion) / 1_000_000;
    return { elapsedMs: performance.now() - this.startedAt, countTokenRequests: this.countRequests, generationCalls: this.generationCalls, retryAttempts: this.retries,
      inputTokens: this.inputTokens, outputTokens: this.outputTokens, complementaryAnalyses: this.complementary, maxWallMs: this.limits.maxWallMs,
      maxInputTokens: this.limits.maxInputTokens, maxOutputTokensPerCall: this.limits.maxOutputTokens, maxTotalOutputTokens: this.limits.maxTotalOutputTokens,
      maxGenerationCalls: this.limits.maxGenerationCalls,
      maxComplementaryAnalyses: this.limits.maxComplementaryAnalyses, estimatedCostUsd, maxEstimatedCostUsd: this.limits.maxEstimatedCostUsd,
      inputUsdPerMillionTokens: this.inputUsdPerMillion, outputUsdPerMillionTokens: this.outputUsdPerMillion } satisfies AiBudgetSnapshot;
  }
}
