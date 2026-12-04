import type { IngestionResult } from '../ingest.js';
import { analyzeReadyObject, type InspectorObservation, type LocalRound, type LocalRoundOptions } from '../deterministic/local-round.js';
import { InspectionBudget } from '../deterministic/budget.js';
import type { AiProvider, GeminiConfiguration, Hom004AnalysisResult } from './contracts.js';
import { DEFAULT_GEMINI_MODEL, validateGeminiConfiguration } from './contracts.js';
import { AiInspectionBudget } from './budget.js';
import { inspectWithGemini } from './inspector.js';
import { OllamaProvider, type OllamaConfiguration } from './ollama-provider.js';
import { consolidateOpinion, type Hom005Opinion } from '../hom005.js';

export interface Hom004PipelineResult {
  state: 'completed' | 'partial' | 'failed';
  objectSha256: string | null;
  deterministicRound: LocalRound | null;
  contextualAnalysis: Hom004AnalysisResult | null;
  failure: string | null;
  providerAttempts: Array<{ provider: 'vertex-ai' | 'ollama'; model: string; serverVersion?: string; modelDigest?: string; configurationSha256?: string; state: 'completed' | 'partial' | 'failed'; failure: string | null }>;
  opinion: Hom005Opinion;
}

export interface Hom004PipelineInput {
  inspectionId: string;
  ingestion: IngestionResult;
  quarantineDirectory: string;
  provider: AiProvider;
  fallbackProvider?: AiProvider;
  configuration: GeminiConfiguration;
  deterministicOptions?: LocalRoundOptions;
  signal?: AbortSignal;
  /** Optional, non-authoritative progress hook for checkpointing an operator-visible run report. */
  onStageObservation?: (event: { stage: 'hom003_started' | 'hom003_completed' | 'hom003_failed' | 'hom004_started' | 'hom004_completed' | 'hom005_completed'; failure?: string; deterministicRound?: LocalRound; contextualAnalysis?: Hom004AnalysisResult; opinion?: Hom005Opinion }) => void;
  onInspectorObservation?: (event: InspectorObservation) => void;
}

/** Fixed local HOM-002 -> HOM-003 -> HOM-004 -> deterministic HOM-005 sequence. */
export async function runHom004Pipeline(input: Hom004PipelineInput): Promise<Hom004PipelineResult> {
  if (input.ingestion.status !== 'ready') {
    const opinion = consolidateOpinion({ inspectionId: input.inspectionId, ingestion: input.ingestion, generatedAt: new Date().toISOString() });
    input.onStageObservation?.({ stage: 'hom005_completed', opinion });
    return { state: opinion.analysisStatus, objectSha256: opinion.objectSha256, deterministicRound: null, contextualAnalysis: null, failure: 'hom002_ready_input_required', providerAttempts: [], opinion };
  }
  const startedAt = new Date().toISOString();
  const overallSignal = input.signal;
  let deterministicRound: LocalRound;
  input.onStageObservation?.({ stage: 'hom003_started' });
  try {
    deterministicRound = await analyzeReadyObject(input.ingestion, input.quarantineDirectory, overallSignal, {
      ...input.deterministicOptions,
      inspectionId: input.inspectionId,
      ...(input.onInspectorObservation ? { onInspectorObservation: input.onInspectorObservation } : {}),
      budget: new InspectionBudget({ wallMs: 600_000, configReadBytes: 2 * 1024 * 1024 * 1024, processes: 16, configEntries: 20_000 }),
    });
  } catch (error) {
    const safeFailure = error instanceof Error && /^[a-z][a-z0-9_]{2,80}$/.test(error.message) ? error.message : 'hom003_deterministic_inspection_failed';
    input.onStageObservation?.({ stage: 'hom003_failed', failure: safeFailure });
    const opinion = consolidateOpinion({ inspectionId: input.inspectionId, ingestion: input.ingestion, stageFailure: { stage: 'hom003', code: safeFailure }, generatedAt: new Date().toISOString() });
    input.onStageObservation?.({ stage: 'hom005_completed', opinion });
    return { state: 'failed', objectSha256: input.ingestion.receipt.sha256, deterministicRound: null, contextualAnalysis: null, failure: 'hom003_deterministic_inspection_failed', providerAttempts: [], opinion };
  }
  input.onStageObservation?.({ stage: 'hom003_completed', deterministicRound });
  const deterministicOpinion = consolidateOpinion({ inspectionId: input.inspectionId, ingestion: input.ingestion, deterministicRound, generatedAt: new Date().toISOString() });
  if (deterministicOpinion.verdict === 'rejected') {
    input.onStageObservation?.({ stage: 'hom005_completed', deterministicRound, opinion: deterministicOpinion });
    return { state: 'partial', objectSha256: deterministicRound.objectSha256, deterministicRound, contextualAnalysis: null, failure: null, providerAttempts: [], opinion: deterministicOpinion };
  }
  let config: GeminiConfiguration;
  try { config = validateGeminiConfiguration(input.configuration); }
  catch {
    const opinion = consolidateOpinion({ inspectionId: input.inspectionId, ingestion: input.ingestion, deterministicRound,
      stageFailure: { stage: 'hom004', code: 'hom004_configuration_invalid' }, generatedAt: new Date().toISOString() });
    input.onStageObservation?.({ stage: 'hom004_completed', deterministicRound, failure: 'hom004_configuration_invalid' });
    input.onStageObservation?.({ stage: 'hom005_completed', deterministicRound, opinion });
    return { state: 'partial', objectSha256: deterministicRound.objectSha256, deterministicRound, contextualAnalysis: null,
      failure: 'hom004_configuration_invalid', providerAttempts: [], opinion };
  }
  const aiBudget = new AiInspectionBudget(config);
  const contextualSignal = AbortSignal.any([...(input.signal ? [input.signal] : []), aiBudget.deadlineSignal]);
  input.onStageObservation?.({ stage: 'hom004_started' });
  let contextualAnalysis = await inspectWithGemini({ inspectionId: input.inspectionId, ingestion: input.ingestion, deterministicRound,
    provider: input.provider, configuration: config, budget: aiBudget, startedAt, signal: contextualSignal });
  const providerAttempts: Hom004PipelineResult['providerAttempts'] = [{ provider: input.provider.providerId, model: input.provider.modelId ?? config.model, state: contextualAnalysis.state, failure: contextualAnalysis.failure }];
  const fallbackEligible = new Set(['provider_unavailable', 'provider_timeout', 'quota_exceeded', 'provider_request_failed', 'timeout_or_cancelled']);
  let fallbackProvider = input.fallbackProvider;
  let fallbackConfigurationMissing = false;
  if (!fallbackProvider && process.env.COVIL_OLLAMA_EXPERIMENTAL === '1') {
    try { fallbackProvider = ollamaProviderFromEnvironment(); fallbackConfigurationMissing = !fallbackProvider; }
    catch { fallbackConfigurationMissing = true; }
  }
  if (contextualAnalysis.state === 'failed' && contextualAnalysis.failure && fallbackEligible.has(contextualAnalysis.failure) && !contextualSignal.aborted) {
    const primaryFailure = contextualAnalysis.failure;
    if (!fallbackProvider) {
      if (fallbackConfigurationMissing) providerAttempts.push({ provider: 'ollama', model: 'unconfigured', state: 'failed', failure: 'ollama_fallback_configuration_missing' });
      const result = { state: contextualAnalysis.state, objectSha256: deterministicRound.objectSha256, deterministicRound, contextualAnalysis, failure: contextualAnalysis.failure, providerAttempts } as const;
      input.onStageObservation?.({ stage: 'hom004_completed', deterministicRound, contextualAnalysis, ...(contextualAnalysis.failure ? { failure: contextualAnalysis.failure } : {}) });
      const opinion = consolidateOpinion({ inspectionId: input.inspectionId, ingestion: input.ingestion, deterministicRound, contextualAnalysis, generatedAt: new Date().toISOString() });
      input.onStageObservation?.({ stage: 'hom005_completed', deterministicRound, contextualAnalysis, opinion });
      return { ...result, opinion };
    }
    let identity: { serverVersion: string; model: string; digest: string } | undefined;
    try {
      if (fallbackProvider instanceof OllamaProvider) identity = await fallbackProvider.probeIdentity(contextualSignal);
      const fallbackResult = await inspectWithGemini({ inspectionId: input.inspectionId, ingestion: input.ingestion, deterministicRound,
        provider: fallbackProvider, configuration: config, budget: aiBudget, startedAt, signal: contextualSignal });
      fallbackResult.limitations.push(`primary_provider_attempt_failed:${primaryFailure}`);
      contextualAnalysis = fallbackResult;
      providerAttempts.push({ provider: fallbackProvider.providerId, model: fallbackProvider.modelId ?? config.model,
        ...(identity ? { serverVersion: identity.serverVersion, modelDigest: identity.digest } : {}),
        ...(fallbackProvider.configurationFingerprint ? { configurationSha256: fallbackProvider.configurationFingerprint } : {}), state: fallbackResult.state, failure: fallbackResult.failure });
    } catch {
      providerAttempts.push({ provider: fallbackProvider.providerId, model: fallbackProvider.modelId ?? config.model,
        ...(fallbackProvider.configurationFingerprint ? { configurationSha256: fallbackProvider.configurationFingerprint } : {}), state: 'failed', failure: 'fallback_identity_or_execution_failed' });
    }
  }
  input.onStageObservation?.({ stage: 'hom004_completed', deterministicRound, contextualAnalysis, ...(contextualAnalysis.failure ? { failure: contextualAnalysis.failure } : {}) });
  const opinion = consolidateOpinion({ inspectionId: input.inspectionId, ingestion: input.ingestion, deterministicRound, contextualAnalysis, generatedAt: new Date().toISOString() });
  input.onStageObservation?.({ stage: 'hom005_completed', deterministicRound, contextualAnalysis, opinion });
  return { state: contextualAnalysis.state, objectSha256: deterministicRound.objectSha256, deterministicRound, contextualAnalysis,
    failure: contextualAnalysis.failure, providerAttempts, opinion };
}

/** Creates only an explicitly enabled local Ollama adapter; no model pull/install is attempted. */
export function ollamaProviderFromEnvironment(env: NodeJS.ProcessEnv = process.env): OllamaProvider | undefined {
  if (env.COVIL_OLLAMA_EXPERIMENTAL !== '1' || !env.COVIL_OLLAMA_MODEL) return undefined;
  const integer = (key: string, fallback: number) => {
    const raw = env[key];
    if (raw === undefined) return fallback;
    if (!/^[0-9]+$/.test(raw) || !Number.isSafeInteger(Number(raw))) throw new TypeError(`invalid_${key.toLowerCase()}`);
    return Number(raw);
  };
  const configuration: OllamaConfiguration = { model: env.COVIL_OLLAMA_MODEL,
    ...(env.COVIL_OLLAMA_URL ? { baseUrl: env.COVIL_OLLAMA_URL } : {}), requestTimeoutMs: integer('COVIL_OLLAMA_TIMEOUT_MS', 600_000),
    headersTimeoutMs: integer('COVIL_OLLAMA_HEADERS_TIMEOUT_MS', 30_000), inactivityTimeoutMs: integer('COVIL_OLLAMA_INACTIVITY_TIMEOUT_MS', 120_000),
    numCtx: integer('COVIL_OLLAMA_NUM_CTX', 4096), numThread: integer('COVIL_OLLAMA_NUM_THREAD', 2), numGpu: integer('COVIL_OLLAMA_NUM_GPU', 0), numPredict: integer('COVIL_OLLAMA_NUM_PREDICT', 1024),
    think: env.COVIL_OLLAMA_THINK === '1', keepAlive: integer('COVIL_OLLAMA_KEEP_ALIVE_SECONDS', 0) };
  return new OllamaProvider(configuration);
}

/** Reads only non-secret operator settings; authentication remains Google Application Default Credentials. */
export function vertexConfigurationFromEnvironment(env: NodeJS.ProcessEnv = process.env): GeminiConfiguration {
  const positiveInteger = (key: string, fallback: number): number => {
    const value = env[key];
    if (value === undefined) return fallback;
    if (!/^[0-9]+$/.test(value)) throw new TypeError(`invalid_${key.toLowerCase()}`);
    const parsed = Number(value);
    if (!Number.isSafeInteger(parsed)) throw new TypeError(`invalid_${key.toLowerCase()}`);
    return parsed;
  };
  const nonnegativeInteger = (key: string, fallback: number): number => {
    const value = env[key];
    if (value === undefined) return fallback;
    if (!/^[0-9]+$/.test(value)) throw new TypeError(`invalid_${key.toLowerCase()}`);
    const parsed = Number(value);
    if (!Number.isSafeInteger(parsed)) throw new TypeError(`invalid_${key.toLowerCase()}`);
    return parsed;
  };
  const budget = {
    requestTimeoutMs: positiveInteger('COVIL_GEMINI_REQUEST_TIMEOUT_MS', 120_000),
    maxWallMs: positiveInteger('COVIL_GEMINI_MAX_WALL_MS', 600_000),
    maxInputTokens: positiveInteger('COVIL_GEMINI_MAX_INPUT_TOKENS', 400_000),
    maxOutputTokens: positiveInteger('COVIL_GEMINI_MAX_OUTPUT_TOKENS', 8192),
    maxTotalOutputTokens: positiveInteger('COVIL_GEMINI_MAX_TOTAL_OUTPUT_TOKENS', 24_576),
    maxGenerationCalls: positiveInteger('COVIL_GEMINI_MAX_GENERATION_CALLS', 5),
    maxRetries: nonnegativeInteger('COVIL_GEMINI_MAX_RETRIES', 1),
    maxComplementaryAnalyses: nonnegativeInteger('COVIL_GEMINI_MAX_COMPLEMENTARY', 3),
    maxContextBytes: positiveInteger('COVIL_GEMINI_MAX_CONTEXT_BYTES', 384 * 1024),
    maxEstimatedCostUsd: (() => {
      const raw = env.COVIL_GEMINI_MAX_ESTIMATED_COST_USD;
      if (raw === undefined) return 0.75;
      const parsed = Number(raw);
      if (!Number.isFinite(parsed)) throw new TypeError('invalid_covil_gemini_cost_budget');
      return parsed;
    })(),
    remoteProcessingAuthorized: (() => {
      const raw = env.COVIL_HOM004_REMOTE_PROCESSING_AUTHORIZED;
      if (raw === undefined || raw === '0') return false;
      if (raw === '1') return true;
      throw new TypeError('invalid_covil_hom004_remote_processing_authorization');
    })(),
  };
  return validateGeminiConfiguration({ project: env.COVIL_GEMINI_PROJECT ?? '', location: env.COVIL_GEMINI_LOCATION ?? 'global', model: env.COVIL_GEMINI_MODEL ?? DEFAULT_GEMINI_MODEL, ...budget });
}
