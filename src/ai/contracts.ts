import { createHash } from 'node:crypto';
import type { Content, FunctionCall, GenerateContentResponseUsageMetadata } from '@google/genai';
import type { InspectorId, InspectorResult } from '../deterministic/contracts.js';

export const DEFAULT_GEMINI_MODEL = 'gemini-3.8-flash';
export const HOM004_RESULT_SCHEMA_VERSION = 'covil.hom004.analysis/1.7';
export const HOM004_POLICY_VERSION = 'covil-inspection-policy/1.1';
export const HOM004_PROMPT_VERSION = 'covil-hom004-contextual-inspector/1.5';

export interface GeminiConfiguration {
  project: string;
  location: string;
  model: string;
  requestTimeoutMs?: number;
  maxWallMs?: number;
  maxInputTokens?: number;
  maxOutputTokens?: number;
  maxTotalOutputTokens?: number;
  maxGenerationCalls?: number;
  maxRetries?: number;
  maxComplementaryAnalyses?: number;
  maxContextBytes?: number;
  maxEstimatedCostUsd?: number;
  /** Operator consent for sending package-derived context to a remote provider. Defaults to false. */
  remoteProcessingAuthorized?: boolean;
}

export const DEFAULT_GEMINI_CONFIGURATION = Object.freeze({
  requestTimeoutMs: 120_000,
  maxWallMs: 600_000,
  maxInputTokens: 400_000,
  maxOutputTokens: 8192,
  maxTotalOutputTokens: 24_576,
  maxGenerationCalls: 5,
  maxRetries: 1,
  maxComplementaryAnalyses: 3,
  maxContextBytes: 384 * 1024,
  maxEstimatedCostUsd: 0.75,
  remoteProcessingAuthorized: false,
});

export interface ComplementaryRequest {
  inspector: InspectorId | 'context';
  operation: 'analyze' | 'retrieve';
  fileRefs: string[];
  justification: string;
  question: string;
}

export interface ComplementaryRecord extends ComplementaryRequest {
  state: 'accepted' | 'refused' | 'completed' | 'partial' | 'failed';
  reason?: string;
  resultSummary?: unknown;
}

export interface AiBudgetSnapshot {
  elapsedMs: number;
  countTokenRequests: number;
  generationCalls: number;
  retryAttempts: number;
  inputTokens: number;
  inputTokensConfirmed: number;
  inputUsageState: 'not_started' | 'complete' | 'partial' | 'unavailable';
  outputTokens: number;
  outputUsageState: 'not_started' | 'complete' | 'partial' | 'unavailable';
  complementaryAnalyses: number;
  maxWallMs: number;
  maxInputTokens: number;
  maxOutputTokensPerCall: number;
  maxTotalOutputTokens: number;
  maxGenerationCalls: number;
  maxComplementaryAnalyses: number;
  estimatedCostUsd: number;
  estimatedCostByProvider: { 'vertex-ai': number; ollama: number };
  maxEstimatedCostUsd: number;
  inputUsdPerMillionTokens: number;
  outputUsdPerMillionTokens: number;
}

export const APPROVED_GEMINI_MODELS = Object.freeze({
  // Standard (non-promotional) rate, retained as a conservative budget estimate across the 2026 promotion boundary.
  'gemini-3.8-flash': { global: { inputUsdPerMillionTokens: 1.5, outputUsdPerMillionTokens: 7.5 }, regional: { inputUsdPerMillionTokens: 1.65, outputUsdPerMillionTokens: 8.25 } },
  'gemini-3.5-flash': { global: { inputUsdPerMillionTokens: 1.5, outputUsdPerMillionTokens: 9.0 }, regional: { inputUsdPerMillionTokens: 1.65, outputUsdPerMillionTokens: 9.9 } },
  'gemini-3.5-flash-lite': { global: { inputUsdPerMillionTokens: 0.3, outputUsdPerMillionTokens: 2.5 }, regional: { inputUsdPerMillionTokens: 0.33, outputUsdPerMillionTokens: 2.75 } },
});

export interface AiProviderRequest {
  contents: Content[];
  signal: AbortSignal;
  maxOutputTokens: number;
  toolsEnabled: boolean;
  onProgress?: (progress: { elapsedMs: number; inputTokens?: number; outputTokens?: number }) => void;
}

export interface AiProviderResponse {
  text?: string;
  functionCalls: FunctionCall[];
  modelVersion?: string;
  finishReason?: string;
  usage?: GenerateContentResponseUsageMetadata;
  candidateContent?: Content;
  inputTokensUsed?: number;
  outputTokensUsed?: number;
  providerVersion?: string;
  modelDigest?: string;
}

export interface AiProvider {
  readonly providerId: 'vertex-ai' | 'ollama';
  readonly modelId?: string;
  readonly institutionalEligible?: boolean;
  readonly configurationFingerprint?: string;
  readonly providerVersion?: string | undefined;
  readonly modelDigest?: string | undefined;
  prepare?(signal: AbortSignal): Promise<void>;
  /** Conservative allowance for structured-output/tool payload not reliably represented by countTokens. */
  additionalInputTokenReservation?(toolsEnabled: boolean): number;
  countTokens(contents: Content[], toolsEnabled: boolean, signal: AbortSignal, maxOutputTokens?: number): Promise<number>;
  generate(request: AiProviderRequest): Promise<AiProviderResponse>;
}

/** Compatibility alias retained for existing HOM-004 callers. */
export type GeminiProvider = AiProvider;

export interface Hom004Finding {
  id: string;
  kind: 'contextual_interpretation' | 'unconfirmed_hypothesis';
  category: string;
  title: string;
  severity: 'informational' | 'low' | 'medium' | 'high' | 'critical' | 'unknown';
  confidence: number;
  summary: string;
  justification: string;
  locations: Array<{ fileRef: string; path: string; line?: number; column?: number }>;
  evidenceRefs: string[];
  deterministicFindingRefs: string[];
}

export type Hom004CognitiveElementType = 'summary' | 'finding' | 'behavior_assessment' | 'procedure_assessment' | 'age_rating';
export type Hom004IncongruenceCode =
  | 'file_reference_not_found' | 'evidence_reference_not_found' | 'deterministic_finding_reference_not_found'
  | 'finding_without_verifiable_reference'
  | 'location_ambiguous' | 'location_reference_missing' | 'line_not_found' | 'column_not_found' | 'location_reference_mismatch'
  | 'behavior_without_verifiable_reference' | 'procedure_not_selected_or_duplicate' | 'procedure_addressed_without_verifiable_reference'
  | 'age_rating_without_verified_support' | 'depends_on_incongruent_element' | 'summary_depends_on_incongruent_elements';
export type Hom004LocationValidationState = 'original_validated' | 'incongruent_with_candidates' | 'incongruent_no_candidates' | 'not_provided' | 'not_applicable';

/** Sanitized model declarations and deterministic, non-authoritative investigation results. */
export interface Hom004InvestigativeItem {
  id: string;
  elementType: Hom004CognitiveElementType;
  index: number;
  declared: Record<string, unknown>;
  validationState: 'validated' | 'incongruent' | 'unverified';
  incongruences: Hom004IncongruenceCode[];
  locationState: Hom004LocationValidationState;
  dependencies: string[];
  candidates: Array<{
    fileRef: string;
    path: string;
    line: number;
    column: number | null;
    snippet: string;
    snippetTruncated: boolean;
    methods: Array<'declared_file' | 'declared_location' | 'literal_identifier' | 'controlled_api_pattern' | 'deterministic_finding'>;
    exactMentionMatches: number;
    apiPatternMatches: number;
    deterministicFindingRefs: string[];
  }>;
  investigation: { state: 'not_needed' | 'searched' | 'limited'; filesExamined: number; bytesExamined: number; methods: string[]; candidateLimitReached: boolean; limitations: string[] };
}

export interface Hom004AnalysisResult {
  schemaVersion: typeof HOM004_RESULT_SCHEMA_VERSION;
  inspectionId: string;
  objectSha256: string;
  provider: 'vertex-ai' | 'ollama';
  model: string;
  modelVersion: string | null;
  providerVersion: string | null;
  modelDigest: string | null;
  promptVersion: string;
  promptSha256: string;
  policyVersion: string;
  policySha256: string;
  configurationSha256: string;
  state: 'completed' | 'partial' | 'failed';
  contextualAnalysisCompleted: boolean;
  deterministicCoverage: 'complete' | 'partial' | 'failed';
  institutionalSufficiency: 'not_assessed_by_hom004';
  failure: string | null;
  /** Safe, enum-only diagnostics for rejected model declarations; never includes raw response text or reference values. */
  validationDiagnostics: Array<{
    rule: Hom004IncongruenceCode;
    elementType: Hom004CognitiveElementType;
    itemId: string;
    declaredState: string | null;
    fileRefCount: number;
    evidenceRefCount: number;
    deterministicFindingRefCount: number;
    lineDeclared: boolean;
    columnDeclared: boolean;
    candidateCount: number;
  }>;
  summary: string;
  deterministicResults: InspectorResult[];
  context: { sha256: string; instructionsVersion: string; instructionsSha256: string; validatedProfile: 'vlg' | 'other'; remoteProcessingAuthorized: boolean; processingMode: 'remote' | 'local' | 'none'; packageContentProcessingAllowed: boolean; packageContentTransmissionAllowed: boolean;
    procedures: Array<{ id: string; version: string; sha256: string; groupId: string | null; instructionState: 'delivered' | 'selected_not_confirmed' | 'omitted'; modelReportedCoverage: 'addressed' | 'partial' | 'not_assessed' | 'not_reported' | 'not_applicable'; validationState: 'validated' | 'incongruent' | 'unverified' | 'not_reported'; incongruences: Hom004IncongruenceCode[]; rationale: string | null; fileRefs: string[]; evidenceRefs: string[]; deterministicFindingRefs: string[]; reason: string }>;
    files: Array<{ fileRef: string; path: string; sha256: string; bytes: number; contentType: 'text' | 'binary'; contentIncluded: boolean; disposition: 'included' | 'included_with_redactions' | 'omitted_binary' | 'omitted_remote_processing_unauthorized' | 'omitted_non_vlg_gitleaks_gate' | 'omitted_context_budget'; contentOmissionReason: string | null; redactionCount: number; truncated: false }>;
    includedFiles: number; omittedFiles: number; includedBytes: number; omittedBytes: number; deterministicFindingsIncluded: number; deterministicFindingsOmitted: number; redactedFiles: number; limitations: string[] };
  investigativeItems: Hom004InvestigativeItem[];
  investigationSummary: { totalElements: number; validatedElements: number; incongruentElements: number; unverifiedElements: number; investigativeOnlyElements: number; candidates: number; filesExamined: number; bytesExamined: number; limitsReached: boolean };
  findings: Hom004Finding[];
  behaviorAssessments: Array<{ topic: string; state: 'consistent' | 'concern' | 'unresolved' | 'not_applicable'; summary: string; fileRefs: string[]; evidenceRefs: string[] }>;
  uncertainties: string[];
  limitations: string[];
  ageRating: { suggested: 'none' | 'L' | '10' | '12' | '14' | '16' | '18'; descriptors: string[]; justification: string; confidence: number };
  complementaryAnalyses: ComplementaryRecord[];
  metrics: { startedAt: string; completedAt: string; durationMs: number; budget: AiBudgetSnapshot };
}

export function sha256Hex(value: string | Uint8Array): string {
  return createHash('sha256').update(value).digest('hex');
}

export function validateGeminiConfiguration(config: GeminiConfiguration): Required<GeminiConfiguration> {
  const result = { ...DEFAULT_GEMINI_CONFIGURATION, ...config };
  if (!/^[a-z][a-z0-9-]{4,62}$/.test(result.project) || !/^[a-z0-9-]{1,63}$/.test(result.location)) throw new TypeError('invalid_vertex_configuration');
  if (!(result.model in APPROVED_GEMINI_MODELS)) throw new TypeError('unsupported_or_preview_model_id');
  for (const [key, value] of Object.entries(result)) {
    if (key === 'project' || key === 'location' || key === 'model') continue;
    if (key === 'remoteProcessingAuthorized') continue;
    if (typeof value !== 'number' || !Number.isFinite(value)) throw new TypeError('invalid_gemini_budget_configuration');
  }
  if (typeof result.remoteProcessingAuthorized !== 'boolean') throw new TypeError('invalid_remote_processing_authorization');
  // Nine is needed only by the explicitly gated synthetic procedural-staged COG-001
  // comparison (eight procedure calls plus consolidation); the institutional default remains five.
  if (result.requestTimeoutMs < 1_000 || result.requestTimeoutMs > 300_000 || result.maxWallMs < result.requestTimeoutMs || result.maxWallMs > 1_800_000 || result.maxInputTokens < 1_000 || result.maxInputTokens > 900_000 || result.maxOutputTokens < 256 || result.maxOutputTokens > 65_536 || result.maxTotalOutputTokens < result.maxOutputTokens || result.maxTotalOutputTokens > 100_000 || result.maxGenerationCalls < 1 || result.maxGenerationCalls > 9 || result.maxRetries < 0 || result.maxRetries > 2 || result.maxComplementaryAnalyses < 0 || result.maxComplementaryAnalyses > 3 || result.maxContextBytes < 16_384 || result.maxContextBytes > 2 * 1024 * 1024 || result.maxEstimatedCostUsd <= 0 || result.maxEstimatedCostUsd > 5) throw new TypeError('gemini_budget_out_of_range');
  return result;
}

export function summarizeInspectorResult(result: InspectorResult) {
  return {
    inspector: result.inspector,
    version: result.version,
    status: result.status,
    inputSha256: result.inputSha256,
    configurationSha256: result.configurationSha256,
    rulesSha256: result.rulesSha256,
    observedAt: result.observedAt,
    findings: result.findings,
    coverage: result.coverage,
    limitations: result.limitations,
    evidence: result.evidence,
  };
}
