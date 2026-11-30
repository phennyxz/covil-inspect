import type { IngestionResult } from '../ingest.js';
import { analyzeReadyObject, type LocalRound, type LocalRoundOptions } from '../deterministic/local-round.js';
import { InspectionBudget } from '../deterministic/budget.js';
import type { GeminiConfiguration, GeminiProvider, Hom004AnalysisResult } from './contracts.js';
import { DEFAULT_GEMINI_MODEL, validateGeminiConfiguration } from './contracts.js';
import { GeminiInspectionBudget } from './budget.js';
import { inspectWithGemini } from './inspector.js';

export interface Hom004PipelineResult {
  state: 'completed' | 'partial' | 'failed';
  objectSha256: string | null;
  deterministicRound: LocalRound | null;
  contextualAnalysis: Hom004AnalysisResult | null;
  failure: string | null;
}

export interface Hom004PipelineInput {
  inspectionId: string;
  ingestion: IngestionResult;
  quarantineDirectory: string;
  provider: GeminiProvider;
  configuration: GeminiConfiguration;
  deterministicOptions?: LocalRoundOptions;
  signal?: AbortSignal;
}

/** Fixed local HOM-002-ready -> HOM-003 -> Gemini order. It does not calculate a final verdict. */
export async function runHom004Pipeline(input: Hom004PipelineInput): Promise<Hom004PipelineResult> {
  const config = validateGeminiConfiguration(input.configuration);
  if (input.ingestion.status !== 'ready') return { state: 'failed', objectSha256: null, deterministicRound: null, contextualAnalysis: null, failure: 'hom002_ready_input_required' };
  const startedAt = new Date().toISOString();
  const aiBudget = new GeminiInspectionBudget(config);
  const overallSignal = AbortSignal.any([...(input.signal ? [input.signal] : []), aiBudget.deadlineSignal]);
  let deterministicRound: LocalRound;
  try {
    deterministicRound = await analyzeReadyObject(input.ingestion, input.quarantineDirectory, overallSignal, {
      ...input.deterministicOptions,
      budget: new InspectionBudget({ wallMs: Math.min(600_000, config.maxWallMs), configReadBytes: 2 * 1024 * 1024 * 1024, processes: 16, configEntries: 20_000 }),
    });
  } catch {
    return { state: 'failed', objectSha256: input.ingestion.receipt.sha256, deterministicRound: null, contextualAnalysis: null, failure: 'hom003_deterministic_inspection_failed' };
  }
  const contextualAnalysis = await inspectWithGemini({ inspectionId: input.inspectionId, ingestion: input.ingestion, deterministicRound,
    provider: input.provider, configuration: config, budget: aiBudget, startedAt, signal: overallSignal });
  return { state: contextualAnalysis.state, objectSha256: deterministicRound.objectSha256, deterministicRound, contextualAnalysis,
    failure: contextualAnalysis.failure };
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
  };
  return validateGeminiConfiguration({ project: env.COVIL_GEMINI_PROJECT ?? '', location: env.COVIL_GEMINI_LOCATION ?? 'global', model: env.COVIL_GEMINI_MODEL ?? DEFAULT_GEMINI_MODEL, ...budget });
}
