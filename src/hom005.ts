import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import { Ajv2020 } from 'ajv/dist/2020.js';
import opinionSchema from './schemas/hom005-opinion.schema.json' with { type: 'json' };
import { INSPECTORS, isInspectorResult, type InspectorId, type InspectorResult, type NormalizedFinding } from './deterministic/contracts.js';
import type { LocalRound } from './deterministic/local-round.js';
import type { IngestionResult } from './ingest.js';
import type { Hom004AnalysisResult } from './ai/contracts.js';
import { sanitizePackageDerivedText } from './ai/context.js';
import { isHom004AnalysisResult } from './ai/inspector.js';
import { analyzeCapabilities, AST_RULES_SHA256, LOCAL_CONFIG_SHA256 } from './deterministic/local-analysis.js';
import { strictJson, validateSdp } from './sdp.js';
import { validateVlg } from './vlg.js';

export const HOM005_SCHEMA_VERSION = 'covil.hom005.opinion/1.1';
export const HOM005_POLICY_ID = 'covil-inspection-policy/1.2';

export const HOM005_RULES = Object.freeze([
  { id: 'HOM5-002-STRUCTURE', version: '1.0', source: 'HOM-002', mandatory: true },
  { id: 'HOM5-002-SIGNATURE-CA', version: '1.0', source: 'HOM-002', mandatory: true },
  { id: 'HOM5-003-CAPABILITY-DECLARATION', version: '1.1', source: 'HOM-002/HOM-003/covil-ast', mandatory: true },
  { id: 'HOM5-SOURCE-LINKAGE', version: '1.0', source: 'HOM-002/HOM-003/HOM-004', mandatory: true },
  { id: 'HOM5-EVIDENCE-INTEGRITY', version: '1.0', source: 'HOM-003/evidence-store', mandatory: true },
  { id: 'HOM5-003-COVERAGE-CLAMAV', version: '1.1', source: 'HOM-003/clamav', mandatory: true },
  { id: 'HOM5-003-COVERAGE-YARA', version: '1.1', source: 'HOM-003/yara', mandatory: true },
  { id: 'HOM5-003-COVERAGE-OSV', version: '1.1', source: 'HOM-003/osv-scanner', mandatory: true },
  { id: 'HOM5-003-COVERAGE-GITLEAKS', version: '1.1', source: 'HOM-003/gitleaks', mandatory: true },
  { id: 'HOM5-003-COVERAGE-RETIRE', version: '1.1', source: 'HOM-003/retirejs', mandatory: true },
  { id: 'HOM5-003-COVERAGE-SEMGREP', version: '1.1', source: 'HOM-003/semgrep', mandatory: true },
  { id: 'HOM5-003-COVERAGE-AST', version: '1.1', source: 'HOM-003/covil-ast', mandatory: true },
  { id: 'HOM5-003-AGE-INDICATORS', version: '1.0', source: 'HOM-003/text', mandatory: false },
  { id: 'HOM5-004-CONTEXTUAL-SUBSIDIES', version: '1.1', source: 'HOM-004', mandatory: true },
  { id: 'HOM5-004-AGE-RATING', version: '1.0', source: 'HOM-004/HOM-003/text', mandatory: false },
  { id: 'HOM5-REVIEW-ELIGIBILITY', version: '1.0', source: 'HOM-001/HOM-004', mandatory: false },
  { id: 'HOM5-APPROVAL', version: '1.1', source: 'HOM-001/HOM-005', mandatory: false },
] as const);

const POLICY_CANONICAL = 'Policy 1.2: confirmed rejection precedes mandatory insufficiency; mandatory insufficiency precedes eligible human review; approval requires every applicable mandatory requirement to be sufficiently demonstrated; reviewable requirements never establish approval; all residual states are undetermined. Invalid HOM-002 structure/signature and inactive signing keys are confirmed rejection. A literal COVIL capability reference is a confirmed violation only when the AST finding is reproduced by deterministic analysis of files whose inventory hash matches the HOM-002-validated inventory and whose input, configuration and rule identities match. Other scanner/model indicators and hypotheses are not automatic rejection. Security coverage is inventory-applicable: ClamAV, YARA and Gitleaks inspect every package; OSV is applicable when dependency manifests/lockfiles exist; Retire.js when web libraries/assets exist; Semgrep and COVIL AST when supported source code exists; text supports separate age-indicator reporting and does not independently determine the security verdict. If inventory is unavailable, applicability is unknown and requirements fail closed. Aggregate examined/skipped counts and coverage basis do not establish per-file coverage; current HOM-003 contracts expose no per-file coverage proof, so aggregate-only results cannot satisfy coverage requirements. HOM-004 declarations, validation states, references, and correlated inspector execution do not demonstrate semantic pertinence or procedure coverage. Addressed-but-unverified procedures remain insufficient; this prevents automatic approval in the V1 contracts. A traceable unresolved contextual issue is eligible for human review only when no applicable mandatory requirement is insufficient.';
export const HOM005_POLICY_SHA256 = createHash('sha256').update(`${HOM005_POLICY_ID}\n${POLICY_CANONICAL}\n${JSON.stringify(HOM005_RULES)}`).digest('hex');

export type OpinionVerdict = 'approved' | 'rejected' | 'review_required' | 'undetermined';
export type AnalysisStatus = 'completed' | 'partial' | 'failed';
export type RequirementState = 'satisfied' | 'violation_confirmed' | 'insufficient' | 'reviewable' | 'not_applicable';
export interface OpinionInput {
  inspectionId: string;
  ingestion: IngestionResult;
  deterministicRound?: LocalRound;
  contextualAnalysis?: Hom004AnalysisResult | null;
  stageFailure?: { stage: 'hom003' | 'hom004'; code: string };
  generatedAt: string;
}

export interface OpinionRequirement {
  ruleId: string;
  ruleVersion: string;
  applicable: boolean;
  state: RequirementState;
  evidenceRefs: string[];
  findingRefs: string[];
  limitations: string[];
  rationaleCode: string;
  influence: 'reject' | 'block_approval' | 'human_review' | 'report_only';
}

export function resolveOpinionVerdict(requirements: readonly Pick<OpinionRequirement, 'applicable' | 'state'>[], hasEligibleReviewQuestion: boolean): OpinionVerdict {
  if (requirements.some(item => item.state === 'violation_confirmed')) return 'rejected';
  if (requirements.some(item => item.applicable && item.state === 'insufficient')) return 'undetermined';
  if (!requirements.some(item => item.applicable)) return 'undetermined';
  if (hasEligibleReviewQuestion) return 'review_required';
  return requirements.filter(item => item.applicable).every(item => item.state === 'satisfied') ? 'approved' : 'undetermined';
}

export interface Hom005Opinion {
  schemaVersion: typeof HOM005_SCHEMA_VERSION;
  inspectionId: string;
  objectSha256: string | null;
  policy: { id: string; sha256: string; rules: typeof HOM005_RULES[number][] };
  generatedAt: string;
  analysisStatus: AnalysisStatus;
  verdict: OpinionVerdict;
  decision: { ruleId: string; rationaleCode: string; summary: string };
  sourceLinkage: { compatible: boolean; hom003Compatible: boolean; hom004Compatible: boolean; hom002ObjectSha256: string | null; hom003ObjectSha256: string | null; hom004ObjectSha256: string | null; hom004InspectionId: string | null; diagnostics: string[] };
  stages: {
    hom002: { status: IngestionResult['status']; reason: string; steps: string[]; skipped: string[]; limitations: string[]; inventorySha256: string | null; signature: 'verified' | 'invalid' | 'not_verified' };
    hom003: { status: 'completed' | 'partial' | 'failed' | 'not_run' | 'incompatible'; inspectors: Array<{ id: InspectorId; status: string; version: string | null; inputSha256: string | null; configurationSha256: string | null; rulesSha256: string | null; observedAt: string | null; durationMs: number | null; coverage: { examined: number; skipped: number; basis: string } | null; coverageProof: 'aggregate_only' | 'unavailable'; findingCount: number; limitations: string[]; evidenceRefs: string[] }>; evidenceIntegrity: 'verified' | 'failed' | 'not_checked'; limitations: string[] };
    hom004: { status: 'completed' | 'partial' | 'failed' | 'not_run' | 'incompatible'; provider: string | null; model: string | null; procedureCoverage: Array<{ id: string; applicability: string; declared: string; validation: string; referenceSupport: string; limitations: string[] }>; limitations: string[] };
  };
  requirements: OpinionRequirement[];
  findings: Array<{ id: string; groupId: string; classification: 'deterministic_indicator'; kind: string; value: string; location: NormalizedFinding['location']; declared?: boolean; origins: Array<{ inspector: InspectorId; index: number }>; sourceRefs: string[]; evidenceRefs: string[] }>;
  cognitive: { summary: string; summaryState: 'unverified' | 'unavailable'; findings: Hom004AnalysisResult['findings']; behaviorAssessments: Hom004AnalysisResult['behaviorAssessments']; procedureAssessments: Hom004AnalysisResult['context']['procedures']; investigativeItems: Hom004AnalysisResult['investigativeItems']; uncertainties: string[]; limitations: string[]; provenance: 'sanitized_hom004_subsidiaries_not_independent_truth'; withheld: boolean };
  groups: Array<{ id: string; keySha256: string; sourceRefs: string[]; evidenceRefs: string[]; duplicateCount: number }>;
  contradictions: Array<{ code: string; sourceRefs: string[]; rationaleCode: string }>;
  incongruences: Array<{ itemId: string; elementType: string; validationState: string; codes: string[]; sourceRefs: string[] }>;
  limitations: string[];
  sanitization: { applied: boolean; gitleaksFindings: number; pathsWithheld: number; tokenBudgetLimited: boolean };
  coverage: { requiredInspectorIds: InspectorId[]; completeForSecurity: boolean; ageIndicatorState: 'available' | 'partial' | 'unavailable'; unresolvedRequiredInspectorIds: InspectorId[] };
  ageRating: { state: 'not_established' | 'model_suggestion_unratified'; suggested: string; descriptors: string[]; justification: string | null; deterministicIndicators: Array<{ value: string; path: string; line?: number }>; limitations: string[]; official: false };
  humanReviewQuestions: Array<{ code: string; sourceRefs: string[]; rationaleCode: string }>;
  traceability: { policySha256: string; sourceResultHashes: Record<string, string | null>; summaryCode: string; metrics: { hom003DurationMs: number | null; hom003Budget: unknown | null; hom004DurationMs: number | null; hom004Budget: unknown | null } };
}

const addFormats = createRequire(import.meta.url)('ajv-formats') as typeof import('ajv-formats').default;
const opinionAjv = new Ajv2020({ strict: true, allErrors: true });
addFormats(opinionAjv);
const validateSchema = opinionAjv.compile(opinionSchema);
export function isHom005Opinion(value: unknown): value is Hom005Opinion { return validateSchema(value); }
const producedOpinions = new WeakMap<object, string>();
/** Runtime provenance marker for objects returned by this process's deterministic consolidator. */
export function isHom005ProducedOpinion(value: unknown): value is Hom005Opinion {
  return isHom005Opinion(value) && producedOpinions.get(value) === stable(value);
}

/** Reproduces a persisted opinion from its original stage inputs; no AI or external provider is used. */
export function verifyHom005Provenance(value: unknown, input: OpinionInput): value is Hom005Opinion {
  if (!isHom005Opinion(value)) return false;
  try { return stable(consolidateOpinion(input)) === stable(value); } catch { return false; }
}

function stable(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(stable).join(',')}]`;
  if (value && typeof value === 'object') return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${stable((value as Record<string, unknown>)[key])}`).join(',')}}`;
  return JSON.stringify(value);
}
function hash(value: unknown): string { return createHash('sha256').update(stable(value)).digest('hex'); }
function safeCode(value: string): string { return /^[a-z0-9][a-z0-9_.:-]{0,127}$/.test(value) ? value : 'unspecified'; }
function rule(id: typeof HOM005_RULES[number]['id']) { return HOM005_RULES.find(item => item.id === id)!; }
function requirement(input: Omit<OpinionRequirement, 'ruleVersion'>): OpinionRequirement { return { ...input, ruleVersion: rule(input.ruleId as typeof HOM005_RULES[number]['id']).version }; }
function hasValidHash(value: string | null | undefined): value is string { return typeof value === 'string' && /^[a-f0-9]{64}$/.test(value); }
function objectHash(input: OpinionInput['ingestion']): string | null { return 'receipt' in input && input.receipt ? input.receipt.sha256 : 'sha256' in input ? input.sha256 : null; }
function isVerifiedReadyIngestion(input: IngestionResult): boolean {
  if (input.status !== 'ready' || !('receipt' in input) || !input.receipt || !('evidence' in input) || !input.evidence) return false;
  const requiredSteps = ['receive', 'quarantine', 'zip', 'sdp', 'vlg', 'ca', 'signature'];
  return input.reason === 'hom002_complete' && hasValidHash(input.receipt.sha256) && Number.isSafeInteger(input.receipt.size) && input.receipt.size > 0 &&
    typeof input.receipt.quarantineId === 'string' && input.receipt.quarantineId.length > 0 && hasValidHash(input.evidence.inventorySha256) &&
    [input.evidence.keyId, input.evidence.subjectId, input.evidence.declaredCreatorId].every(value => typeof value === 'string' && value.length > 0) &&
    requiredSteps.every(step => (input.steps as string[]).includes(step)) && input.skipped.length === 0;
}
function sourceEvidenceId(inspector: InspectorId, index: number): string { return `evidence-${inspector}-${String(index + 1).padStart(4, '0')}`; }
function sourceFindingId(inspector: InspectorId, index: number): string { return `finding-${inspector}-${String(index + 1).padStart(4, '0')}`; }

function canonicalFinding(finding: NormalizedFinding): string { return stable({ kind: finding.kind, value: finding.value, location: finding.location, declared: finding.declared ?? null }); }

function redactionContext(round: LocalRound | undefined) {
  const sensitiveTextTokens = new Set<string>(); const sensitivePaths = new Set<string>(); let tokenBudgetLimited = false;
  if (!round) return { sensitiveTextTokens, sensitivePaths, tokenBudgetLimited };
  const gitleaksFindings = round.results.filter(result => result.inspector === 'gitleaks').flatMap(result => result.findings);
  for (const finding of gitleaksFindings) sensitivePaths.add(finding.location.path);
  let scannedBytes = 0;
  const scannedPaths = new Set<string>();
  for (const finding of gitleaksFindings) {
    if (scannedPaths.has(finding.location.path)) continue;
    scannedPaths.add(finding.location.path);
    const source = round.validatedFiles.get(finding.location.path);
    if (!source) continue;
    if (source.length > 4 * 1024 * 1024 - scannedBytes) { tokenBudgetLimited = true; continue; }
    scannedBytes += source.length;
    const lines = source.toString('utf8').split('\n');
    const candidates = finding.location.line === undefined ? lines : [lines[finding.location.line - 1] ?? ''];
    for (const line of candidates) {
      for (const match of line.matchAll(/[A-Za-z0-9_./+=-]{8,}/g)) {
        if (sensitiveTextTokens.size >= 256) { tokenBudgetLimited = true; break; }
        if (match[0].length <= 1024) sensitiveTextTokens.add(match[0]); else tokenBudgetLimited = true;
      }
      if (sensitiveTextTokens.size >= 256) break;
    }
  }
  return { sensitiveTextTokens, sensitivePaths, tokenBudgetLimited };
}

function sanitizeDerived<T>(value: T, context: ReturnType<typeof redactionContext>): T {
  if (typeof value === 'string') return sanitizePackageDerivedText(value, context) as T;
  if (Array.isArray(value)) return value.map(item => sanitizeDerived(item, context)) as T;
  if (value && typeof value === 'object') {
    const result: Record<string, unknown> = {};
    for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
      const safeKey = sanitizePackageDerivedText(key, context);
      const uniqueKey = Object.hasOwn(result, safeKey) ? `${safeKey} [redacted-key-${Object.keys(result).length + 1}]` : safeKey;
      result[uniqueKey] = sanitizeDerived(item, context);
    }
    const entries = Object.entries(result);
    return Object.fromEntries(entries) as T;
  }
  return value;
}

function deterministicFindings(round: LocalRound | undefined, sanitization: ReturnType<typeof redactionContext>) {
  const occurrences = new Map<string, { finding: NormalizedFinding; origins: Array<{ inspector: InspectorId; index: number }>; sourceRefs: string[] }>();
  for (const result of round?.results ?? []) result.findings.forEach((rawFinding, index) => {
    const sensitive = result.inspector === 'gitleaks' || sanitization.sensitivePaths.has(rawFinding.location.path);
    const finding: NormalizedFinding = { ...rawFinding,
      kind: sanitizePackageDerivedText(rawFinding.kind, sanitization),
      value: sensitive ? '[redacted secret indicator]' : sanitizePackageDerivedText(rawFinding.value, sanitization),
      location: { ...rawFinding.location, path: sensitive ? '[REDACTED_SENSITIVE_PATH]' : sanitizePackageDerivedText(rawFinding.location.path, sanitization) } };
    const key = canonicalFinding(finding); const existing = occurrences.get(key) ?? { finding, origins: [], sourceRefs: [] };
    existing.origins.push({ inspector: result.inspector, index }); existing.sourceRefs.push(sourceFindingId(result.inspector, index));
    occurrences.set(key, existing);
  });
  const rows = [...occurrences.entries()].map(([key, item]) => {
    const keySha256 = createHash('sha256').update(key).digest('hex');
    const groupId = `finding-group-${keySha256}`;
    return { id: `finding-${keySha256}`, groupId, classification: 'deterministic_indicator' as const, ...item.finding, origins: item.origins,
      sourceRefs: [...new Set(item.sourceRefs)].sort(), evidenceRefs: [] };
  }).sort((a, b) => a.id.localeCompare(b.id));
  return { rows, groups: rows.map(row => ({ id: row.groupId, keySha256: row.id.slice('finding-'.length), sourceRefs: row.sourceRefs, evidenceRefs: row.evidenceRefs, duplicateCount: row.sourceRefs.length })) };
}

function sanitizedDeterministicResults(round: LocalRound, sanitization: ReturnType<typeof redactionContext>): InspectorResult[] {
  return round.results.map(result => ({ ...result,
    findings: result.findings.map(finding => {
      const withhold = result.inspector === 'gitleaks' || sanitization.sensitivePaths.has(finding.location.path);
      return { ...finding, value: withhold ? '[redacted secret indicator]' : sanitizePackageDerivedText(finding.value, sanitization),
        location: { ...finding.location, path: withhold ? 'withheld' : sanitizePackageDerivedText(finding.location.path, sanitization) } };
    }),
    limitations: result.limitations.map(value => sanitizePackageDerivedText(value, sanitization)),
  }));
}

function verifyEvidence(round: LocalRound | undefined): boolean {
  if (!round) return false;
  try {
    for (const result of round.results) for (const reference of result.evidence) {
      const bytes = round.evidenceStore.get(reference);
      if (bytes.byteLength !== reference.bytes || createHash('sha256').update(bytes).digest('hex') !== reference.sha256) return false;
    }
    return true;
  } catch { return false; }
}

function evidenceOrigins(round: LocalRound, ref: string): InspectorId | undefined {
  const match = /^evidence-(clamav|yara|osv-scanner|gitleaks|retirejs|semgrep|covil-ast|text)-(\d{4})$/.exec(ref);
  if (!match) return undefined;
  const inspector = match[1] as InspectorId; const index = Number(match[2]) - 1;
  return round.results.find(item => item.inspector === inspector && item.evidence[index])?.inspector;
}
function findingOrigins(round: LocalRound, ref: string): InspectorId | undefined {
  const match = /^finding-(clamav|yara|osv-scanner|gitleaks|retirejs|semgrep|covil-ast|text)-(\d{4})$/.exec(ref);
  if (!match) return undefined;
  const inspector = match[1] as InspectorId; const index = Number(match[2]) - 1;
  return round.results.find(item => item.inspector === inspector && item.findings[index])?.inspector;
}

function applicableInspectorIds(round: LocalRound | undefined): InspectorId[] {
  if (!round) return INSPECTORS.filter(item => item.required && item.id !== 'text').map(item => item.id);
  const paths = [...round.validatedFiles.keys()];
  const hasDependencyManifest = paths.some(path => /(?:^|\/)(?:package(?:-lock)?\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|Cargo\.(?:toml|lock)|go\.(?:mod|sum)|requirements(?:[-_.][^/]*)?\.txt|pyproject\.toml|poetry\.lock|Pipfile\.lock|Gemfile\.lock|composer\.lock|pom\.xml|build\.gradle(?:\.kts)?|Package\.swift|Podfile\.lock)$/i.test(path));
  const hasJavaScript = paths.some(path => /\.(?:js|mjs|cjs|jsx|ts|tsx|html?)$/i.test(path));
  const hasWebLibrary = paths.some(path => /\.(?:js|mjs|cjs|jsx|ts|tsx|css|html?)$/i.test(path));
  const relevant: InspectorId[] = ['clamav', 'yara', 'gitleaks'];
  if (hasDependencyManifest) relevant.push('osv-scanner');
  if (hasWebLibrary) relevant.push('retirejs');
  if (hasJavaScript) relevant.push('semgrep', 'covil-ast');
  return relevant;
}

function hasPerFileCoverageProof(): boolean {
  // No HOM-003 result schema currently carries a per-file coverage ledger.
  return false;
}

function inspectorCoverage(round: LocalRound | undefined) {
  // The HOM-003 result contract has aggregate counts, not a per-file coverage ledger.
  const required = applicableInspectorIds(round);
  const rows = required.map(id => round?.results.find(item => item.inspector === id));
  const unresolved = required.filter((_id, index) => {
    const result = rows[index];
    return !result || result.status !== 'completed' || result.coverage.basis === 'unknown' || result.coverage.skipped > 0 || !hasPerFileCoverageProof();
  });
  return { required, unresolved, rows };
}

function coverageProof(result: InspectorResult | undefined): 'aggregate_only' | 'unavailable' {
  return !result || result.coverage.basis === 'unknown' ? 'unavailable' : 'aggregate_only';
}

function verifiedUndeclaredCapabilityFindings(round: LocalRound | undefined, ingestion: IngestionResult, expectedHash: string | null) {
  if (!round || ingestion.status !== 'ready' || !isVerifiedReadyIngestion(ingestion) || !expectedHash || !('evidence' in ingestion) || !ingestion.evidence) return [];
  const ast = round.results.find(result => result.inspector === 'covil-ast');
  if (!ast || ast.inputSha256 !== expectedHash || ast.configurationSha256 !== LOCAL_CONFIG_SHA256 || ast.rulesSha256 !== AST_RULES_SHA256) return [];
  try {
    const files = new Map([...round.validatedFiles].map(([path, bytes]) => [path, Buffer.from(bytes)]));
    const sdp = validateSdp(files);
    if (createHash('sha256').update(sdp.inventoryBytes).digest('hex') !== ingestion.evidence.inventorySha256) return [];
    validateVlg(sdp);
    const manifest = strictJson(files.get('manifest.json')!) as { capabilities: { required: string[]; optional: string[] } };
    const declared = new Set([...manifest.capabilities.required, ...manifest.capabilities.optional]);
    const reproduced = analyzeCapabilities(files, declared).findings.filter(item => item.kind === 'capability-reference' && item.declared === false);
    const remaining = new Map<string, number>();
    for (const item of reproduced) {
      const key = stable(item);
      remaining.set(key, (remaining.get(key) ?? 0) + 1);
    }
    return ast.findings.flatMap((finding, index) => {
      if (finding.kind !== 'capability-reference' || finding.declared !== false) return [];
      const key = stable(finding);
      const count = remaining.get(key) ?? 0;
      if (!count) return [];
      remaining.set(key, count - 1);
      return [{ result: ast, finding, index }];
    });
  } catch {
    return [];
  }
}

function sourceCompatibility(input: OpinionInput, expectedHash: string | null) {
  const hom003Hash = input.deterministicRound?.objectSha256 ?? null;
  const hom004Hash = input.contextualAnalysis?.objectSha256 ?? null;
  const hom004Id = input.contextualAnalysis?.inspectionId ?? null;
  const diagnostics: string[] = [];
  const hom003Diagnostics: string[] = [];
  const hom004Diagnostics: string[] = [];
  if (expectedHash && !hasValidHash(expectedHash)) hom003Diagnostics.push('hom002_object_hash_invalid');
  if (input.ingestion.status === 'ready' && !isVerifiedReadyIngestion(input.ingestion)) {
    hom003Diagnostics.push('hom002_ready_contract_invalid');
    hom004Diagnostics.push('hom002_ready_contract_invalid');
  }
  if (input.ingestion.status !== 'ready' && (input.deterministicRound || input.contextualAnalysis)) {
    hom003Diagnostics.push('later_stage_without_hom002_ready');
    hom004Diagnostics.push('later_stage_without_hom002_ready');
  }
  if (input.deterministicRound && input.deterministicRound.results.some(result => !isInspectorResult(result))) hom003Diagnostics.push('hom003_inspector_contract_invalid');
  if (input.deterministicRound && new Set(input.deterministicRound.results.map(result => result.inspector)).size !== input.deterministicRound.results.length) hom003Diagnostics.push('hom003_duplicate_inspector_result');
  if (expectedHash && input.deterministicRound && hom003Hash !== expectedHash) hom003Diagnostics.push('hom003_object_hash_mismatch');
  if (input.deterministicRound && input.deterministicRound.inspectionId !== input.inspectionId) hom003Diagnostics.push('hom003_inspection_id_mismatch');
  if (input.deterministicRound?.results.some(result => result.inputSha256 !== expectedHash)) hom003Diagnostics.push('inspector_input_hash_mismatch');
  if (input.contextualAnalysis && !isHom004AnalysisResult(input.contextualAnalysis)) hom004Diagnostics.push('hom004_result_contract_invalid');
  if (expectedHash && input.contextualAnalysis && hom004Hash !== expectedHash) hom004Diagnostics.push('hom004_object_hash_mismatch');
  if (input.contextualAnalysis && hom004Id !== input.inspectionId) hom004Diagnostics.push('hom004_inspection_id_mismatch');
  if (input.contextualAnalysis && input.deterministicRound && stable(input.contextualAnalysis.deterministicResults) !== stable(sanitizedDeterministicResults(input.deterministicRound, redactionContext(input.deterministicRound)))) hom004Diagnostics.push('hom004_deterministic_result_mismatch');
  diagnostics.push(...hom003Diagnostics, ...hom004Diagnostics);
  return { compatible: diagnostics.length === 0, hom003Compatible: hom003Diagnostics.length === 0, hom004Compatible: hom004Diagnostics.length === 0,
    hom002ObjectSha256: expectedHash, hom003ObjectSha256: hom003Hash, hom004ObjectSha256: hom004Hash, hom004InspectionId: hom004Id, diagnostics };
}

function rejectionReasons(ingestion: IngestionResult): string[] {
  if (ingestion.status !== 'rejected') return [];
  const mapped = new Set(['invalid_zip', 'invalid_sdp', 'invalid_vlg', 'signature_missing', 'signature_invalid', 'key_revoked', 'key_suspended']);
  return mapped.has(ingestion.reason) ? [ingestion.reason] : [];
}

const PROCEDURE_DOMAINS: Record<string, InspectorId[]> = {
  'general-analysis': ['clamav', 'yara', 'osv-scanner', 'gitleaks', 'retirejs', 'semgrep', 'covil-ast'],
  'data-flow': ['covil-ast', 'semgrep'], 'network-access': ['semgrep'], 'capability-analysis': ['covil-ast'],
  'code-obfuscation': ['semgrep', 'covil-ast'], 'behavioral-analysis': ['semgrep', 'covil-ast'],
  'dependency-analysis': ['osv-scanner', 'retirejs'], 'secret-analysis': ['gitleaks'],
  'age-rating': ['text'], 'consolidation': ['clamav', 'yara', 'osv-scanner', 'gitleaks', 'retirejs', 'semgrep', 'covil-ast'],
};
const REQUIRED_CONTEXT_PROCEDURES = new Set(['general-analysis', 'capability-analysis', 'behavioral-analysis', 'secret-analysis', 'consolidation']);
const CONDITIONAL_CONTEXT_PROCEDURES = new Set(['data-flow', 'network-access', 'code-obfuscation', 'dependency-analysis']);
const COVERAGE_RULE: Record<InspectorId, typeof HOM005_RULES[number]['id']> = {
  clamav: 'HOM5-003-COVERAGE-CLAMAV', yara: 'HOM5-003-COVERAGE-YARA', 'osv-scanner': 'HOM5-003-COVERAGE-OSV',
  gitleaks: 'HOM5-003-COVERAGE-GITLEAKS', retirejs: 'HOM5-003-COVERAGE-RETIRE', semgrep: 'HOM5-003-COVERAGE-SEMGREP',
  'covil-ast': 'HOM5-003-COVERAGE-AST', text: 'HOM5-003-AGE-INDICATORS',
};

function procedureSupportRows(hom004: Hom004AnalysisResult | undefined, round: LocalRound | undefined): Hom005Opinion['stages']['hom004']['procedureCoverage'] {
  if (!hom004 || !round) return [];
  const applicable = new Set(applicableInspectorIds(round));
  const validEvidence = new Set(round.results.flatMap(result => result.evidence.map((_, index) => sourceEvidenceId(result.inspector, index))));
  const validFindings = new Set(round.results.flatMap(result => result.findings.map((_, index) => sourceFindingId(result.inspector, index))));
  const validFiles = new Set(hom004.context.files.map(file => file.fileRef));
  return hom004.context.procedures.map(row => {
    const domains = (PROCEDURE_DOMAINS[row.id] ?? []).filter(id => applicable.has(id));
    const referenceOrigins = [...row.evidenceRefs.map(ref => ({ ref, inspector: evidenceOrigins(round, ref) })), ...row.deterministicFindingRefs.map(ref => ({ ref, inspector: findingOrigins(round, ref) }))];
    const referencesValid = row.fileRefs.every(ref => validFiles.has(ref)) && row.evidenceRefs.every(ref => validEvidence.has(ref)) && row.deterministicFindingRefs.every(ref => validFindings.has(ref));
    const matchingDomains = new Set(referenceOrigins.filter(item => item.inspector && domains.includes(item.inspector)).map(item => item.inspector!));
    const domainsExecuted = domains.length > 0 && domains.every(id => {
      const result = round.results.find(item => item.inspector === id);
      return !!result && result.status === 'completed' && result.coverage.basis !== 'unknown' && result.coverage.skipped === 0 && matchingDomains.has(id);
    });
    const refsCount = row.fileRefs.length + row.evidenceRefs.length + row.deterministicFindingRefs.length;
    const referenceSupport = !referencesValid ? 'invalid_or_unbound_references' : refsCount === 0 ? 'no_references' : domainsExecuted ? 'execution_correlated_coverage_unproven' : refsCount === row.fileRefs.length ? 'file_references_only' : 'references_exist_without_complete_domain_support';
    const limitations = referenceSupport === 'execution_correlated_coverage_unproven'
      ? ['aggregate_counts_do_not_prove_per_file_coverage', 'references_do_not_prove_procedure_pertinence'] : [referenceSupport, 'model_validation_state_does_not_establish_semantic_pertinence'];
    const applicability = row.instructionState === 'omitted' ? 'omitted' : REQUIRED_CONTEXT_PROCEDURES.has(row.id) ? 'mandatory'
      : CONDITIONAL_CONTEXT_PROCEDURES.has(row.id) ? 'conditional_selected' : 'separate_reporting';
    return { id: row.id, applicability, declared: row.modelReportedCoverage, validation: row.validationState, referenceSupport, limitations };
  });
}

function ageRating(hom004: Hom004AnalysisResult | undefined, round: LocalRound | undefined, sanitization: ReturnType<typeof redactionContext>): Hom005Opinion['ageRating'] {
  const text = round?.results.find(result => result.inspector === 'text');
  const deterministicIndicators = (text?.findings ?? []).filter(item => item.kind === 'text-indicator').map(item => ({ value: sanitizePackageDerivedText(item.value, sanitization), path: sanitizePackageDerivedText(item.location.path, sanitization), ...(item.location.line === undefined ? {} : { line: item.location.line }) }));
  if (!hom004 || hom004.ageRating.suggested === 'none') return { state: 'not_established', suggested: 'none', descriptors: [], justification: null, deterministicIndicators, limitations: [...(text?.limitations ?? []), ...(!hom004 ? ['cognitive_age_rating_unavailable'] : ['no_rating_suggested'])], official: false };
  return { state: 'model_suggestion_unratified', suggested: hom004.ageRating.suggested, descriptors: hom004.ageRating.descriptors.map(value => sanitizePackageDerivedText(value, sanitization)),
    justification: sanitizePackageDerivedText(hom004.ageRating.justification, sanitization), deterministicIndicators, limitations: ['model_suggestion_is_contextual_and_not_an_official_classification', ...((text?.status === 'completed') ? [] : ['text_indicator_coverage_incomplete'])], official: false };
}

function hashStage(value: unknown): string | null { return value === undefined || value === null ? null : hash(value); }

export function consolidateOpinion(input: OpinionInput): Hom005Opinion {
  if (!/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/.test(input.inspectionId)) throw new TypeError('invalid_inspection_id');
  if (!Number.isFinite(Date.parse(input.generatedAt)) || new Date(input.generatedAt).toISOString() !== input.generatedAt) throw new TypeError('invalid_generated_at');
  const objHash = objectHash(input.ingestion);
  const binding = sourceCompatibility(input, objHash);
  // Keep independently verified deterministic results when only the cognitive result is incompatible.
  const boundRound = binding.hom003Compatible ? input.deterministicRound : undefined;
  const boundHom004 = binding.hom003Compatible && binding.hom004Compatible ? input.contextualAnalysis ?? undefined : undefined;
  const evidenceOk = verifyEvidence(boundRound);
  const rows = inspectorCoverage(boundRound);
  const inspectorById = new Map((boundRound?.results ?? []).map(result => [result.inspector, result]));
  const sanitization = redactionContext(boundRound);
  const findings = deterministicFindings(boundRound, sanitization);
  const requirements: OpinionRequirement[] = [];
  const rejected = rejectionReasons(input.ingestion);
  const hasFullObject = hasValidHash(objHash);
  const h2Verified = isVerifiedReadyIngestion(input.ingestion) && hasFullObject;
  const explicitSignatureViolation = rejected.some(reason => ['signature_missing', 'signature_invalid', 'key_revoked', 'key_suspended'].includes(reason));
  requirements.push(requirement({ ruleId: 'HOM5-002-STRUCTURE', applicable: true,
    state: h2Verified ? 'satisfied' : rejected.includes('invalid_zip') || rejected.includes('invalid_sdp') || rejected.includes('invalid_vlg') ? 'violation_confirmed' : 'insufficient',
    evidenceRefs: hasFullObject ? ['hom002:package-hash'] : [], findingRefs: [], limitations: h2Verified ? [] : ['hom002_structure_not_ready'],
    rationaleCode: h2Verified ? 'hom002_validated_structure_and_inventory' : rejected[0] ?? input.ingestion.status, influence: h2Verified ? 'report_only' : rejected.length ? 'reject' : 'block_approval' }));
  requirements.push(requirement({ ruleId: 'HOM5-002-SIGNATURE-CA', applicable: true,
    state: h2Verified ? 'satisfied' : explicitSignatureViolation ? 'violation_confirmed' : 'insufficient', evidenceRefs: 'evidence' in input.ingestion && input.ingestion.evidence ? ['hom002:signature-and-ca'] : [], findingRefs: [],
    limitations: h2Verified ? [] : ['required_signature_or_ca_state_not_verified'], rationaleCode: h2Verified ? 'signature_and_active_ca_key_verified' : rejected.find(reason => ['signature_missing', 'signature_invalid', 'key_revoked', 'key_suspended'].includes(reason)) ?? 'signature_or_ca_not_verified', influence: explicitSignatureViolation ? 'reject' : h2Verified ? 'report_only' : 'block_approval' }));

  const undeclaredCandidates = (boundRound?.results ?? []).filter(result => result.inspector === 'covil-ast').flatMap(result => result.findings.map((finding, index) => ({ result, finding, index })))
    .filter(item => item.finding.kind === 'capability-reference' && item.finding.declared === false);
  const undeclared = verifiedUndeclaredCapabilityFindings(boundRound, input.ingestion, objHash);
  const ast = inspectorById.get('covil-ast');
  const astCoverageSufficient = ast?.status === 'completed' && ast.coverage.basis !== 'unknown' && ast.coverage.skipped === 0 && hasPerFileCoverageProof();
  requirements.push(requirement({ ruleId: 'HOM5-003-CAPABILITY-DECLARATION', applicable: true, state: undeclared.length ? 'violation_confirmed' : astCoverageSufficient ? 'satisfied' : 'insufficient',
    evidenceRefs: undeclared.flatMap(item => item.result.evidence.map((_, index) => sourceEvidenceId(item.result.inspector, index))),
    findingRefs: (undeclared.length ? undeclared : undeclaredCandidates).map(item => sourceFindingId(item.result.inspector, item.index)),
    limitations: undeclared.length ? [] : undeclaredCandidates.length ? ['ast_finding_not_reproduced_from_inventory_linked_package'] : astCoverageSufficient ? [] : ['ast_per_file_coverage_not_demonstrated'],
    rationaleCode: undeclared.length ? 'literal_undeclared_covil_capability_reproduced_from_signed_inventory' : undeclaredCandidates.length ? 'ast_capability_finding_integrity_or_source_link_unverified' : astCoverageSufficient ? 'ast_per_file_scan_complete_without_undeclared_literal_finding' : 'ast_capability_coverage_incomplete', influence: undeclared.length ? 'reject' : astCoverageSufficient ? 'report_only' : 'block_approval' }));

  const unresolvedInspectorIds: InspectorId[] = [];
  for (const definition of INSPECTORS.filter(item => item.required)) {
    const id = definition.id;
    const result = inspectorById.get(id);
    const textOnly = id === 'text';
    const relevant = rows.required.includes(id);
    const proof = coverageProof(result);
    const state: RequirementState = !relevant ? 'not_applicable' : !boundRound || !result || result.status !== 'completed' || result.coverage.basis === 'unknown' || result.coverage.skipped > 0 || !hasPerFileCoverageProof() ? 'insufficient' : 'satisfied';
    if (relevant && state === 'insufficient') unresolvedInspectorIds.push(id);
    requirements.push(requirement({ ruleId: COVERAGE_RULE[id], applicable: relevant, state,
      evidenceRefs: result?.evidence.map((_, index) => sourceEvidenceId(id, index)) ?? [], findingRefs: result?.findings.map((_, index) => sourceFindingId(id, index)) ?? [],
      limitations: result?.limitations.map(safeCode) ?? (!result ? ['required_inspector_result_missing'] : []),
      rationaleCode: !relevant ? textOnly ? 'text_is_separate_age_indicator_support' : 'inspector_not_applicable_to_validated_inventory' : state === 'satisfied' ? 'required_inspector_per_file_coverage_verified' : proof === 'aggregate_only' ? 'per_file_coverage_not_in_hom003_contract' : 'required_inspector_coverage_or_execution_incomplete',
      influence: !relevant || state === 'satisfied' ? 'report_only' : 'block_approval' }));
  }

  const contextualComplete = Boolean(boundHom004 && boundHom004.state !== 'failed' && boundHom004.contextualAnalysisCompleted && boundHom004.failure === null);
  const validProcedureRows = procedureSupportRows(boundHom004, boundRound);
  const requiredProcedureRows = validProcedureRows.filter(row => REQUIRED_CONTEXT_PROCEDURES.has(row.id) || CONDITIONAL_CONTEXT_PROCEDURES.has(row.id) && row.applicability === 'conditional_selected');
  const unsupportedProcedureIds = requiredProcedureRows.filter(row => row.declared !== 'addressed' || row.validation !== 'validated' || row.referenceSupport !== 'per_file_domain_coverage_verified').map(row => row.id);
  const h4Sufficient = contextualComplete && requiredProcedureRows.length === REQUIRED_CONTEXT_PROCEDURES.size + validProcedureRows.filter(row => CONDITIONAL_CONTEXT_PROCEDURES.has(row.id) && row.applicability === 'conditional_selected').length
    && [...REQUIRED_CONTEXT_PROCEDURES].every(id => requiredProcedureRows.some(row => row.id === id)) && unsupportedProcedureIds.length === 0;
  requirements.push(requirement({ ruleId: 'HOM5-004-CONTEXTUAL-SUBSIDIES', applicable: true, state: h4Sufficient ? 'satisfied' : 'insufficient', evidenceRefs: [], findingRefs: [],
    limitations: !boundHom004 ? ['hom004_not_run_or_unavailable'] : unsupportedProcedureIds.map(id => `procedure_support_unverified:${safeCode(id)}`).concat(['procedure_validation_state_and_model_declaration_do_not_confirm_semantic_pertinence', 'deterministic_domain_execution_corroboration_does_not_confirm_model_interpretation']),
    rationaleCode: !boundHom004 ? input.stageFailure?.code ?? 'hom004_not_available' : h4Sufficient ? 'contextual_subsidiaries_sufficiently_supported' : 'contextual_analysis_not_independently_sufficient', influence: h4Sufficient ? 'report_only' : 'block_approval' }));

  const age = ageRating(boundHom004, boundRound, sanitization);
  requirements.push(requirement({ ruleId: 'HOM5-004-AGE-RATING', applicable: false, state: 'not_applicable', evidenceRefs: [], findingRefs: [], limitations: age.limitations, rationaleCode: 'age_rating_is_separate_contextual_metadata_not_security_verdict', influence: 'report_only' }));

  const reviewCandidates: Hom005Opinion['humanReviewQuestions'] = [];
  if (boundHom004) {
    for (const [index, item] of boundHom004.findings.entries()) {
      if (item.kind !== 'unconfirmed_hypothesis') continue;
      const refsValid = item.evidenceRefs.length + item.deterministicFindingRefs.length > 0 &&
        item.evidenceRefs.every(ref => !!boundRound && !!evidenceOrigins(boundRound, ref)) &&
        item.deterministicFindingRefs.every(ref => !!boundRound && !!findingOrigins(boundRound, ref));
      if (refsValid) reviewCandidates.push({ code: `HOM5-HYPOTHESIS-${String(index + 1).padStart(4, '0')}`, sourceRefs: [...item.evidenceRefs, ...item.deterministicFindingRefs], rationaleCode: 'traceable_unconfirmed_contextual_hypothesis_for_operator_review' });
    }
    for (const [index, item] of boundHom004.behaviorAssessments.entries()) {
      if (item.state !== 'unresolved') continue;
      const refsValid = item.fileRefs.length + item.evidenceRefs.length > 0 && item.evidenceRefs.every(ref => !!boundRound && !!evidenceOrigins(boundRound, ref));
      if (refsValid) reviewCandidates.push({ code: `HOM5-BEHAVIOR-${String(index + 1).padStart(4, '0')}`, sourceRefs: item.evidenceRefs, rationaleCode: 'traceable_unresolved_contextual_assessment_for_operator_review' });
    }
  }
  const hasMandatoryInsufficiency = requirements.some(item => item.applicable && item.state === 'insufficient');
  const reviewEligible = reviewCandidates.length > 0 && !hasMandatoryInsufficiency;
  requirements.push(requirement({ ruleId: 'HOM5-REVIEW-ELIGIBILITY', applicable: reviewCandidates.length > 0, state: reviewEligible ? 'reviewable' : 'not_applicable', evidenceRefs: reviewCandidates.flatMap(item => item.sourceRefs), findingRefs: [], limitations: [],
    rationaleCode: reviewEligible ? 'traceable_unconfirmed_context_requires_distributor_review' : 'no_eligible_human_review_question_after_precedence', influence: reviewEligible ? 'human_review' : 'report_only' }));

  const sourceMismatch = !binding.compatible;
  const linkageApplicable = Boolean(input.deterministicRound || input.contextualAnalysis);
  requirements.push(requirement({ ruleId: 'HOM5-SOURCE-LINKAGE', applicable: linkageApplicable,
    state: !linkageApplicable ? 'not_applicable' : sourceMismatch ? 'insufficient' : 'satisfied', evidenceRefs: [], findingRefs: [], limitations: binding.diagnostics,
    rationaleCode: !linkageApplicable ? 'later_stage_results_not_available' : sourceMismatch ? 'stage_results_not_bound_to_same_inspection_object' : 'provided_stage_results_bound_to_inspection_object',
    influence: !linkageApplicable ? 'report_only' : sourceMismatch ? 'block_approval' : 'report_only' }));
  requirements.push(requirement({ ruleId: 'HOM5-EVIDENCE-INTEGRITY', applicable: Boolean(input.deterministicRound),
    state: !input.deterministicRound ? 'not_applicable' : !evidenceOk ? 'insufficient' : 'satisfied', evidenceRefs: [], findingRefs: [],
    limitations: !input.deterministicRound ? ['deterministic_evidence_not_available'] : !evidenceOk ? ['private_evidence_integrity_verification_failed'] : [],
    rationaleCode: !input.deterministicRound ? 'hom003_evidence_not_available' : !evidenceOk ? 'deterministic_evidence_integrity_failed' : 'all_private_evidence_references_verified',
    influence: input.deterministicRound && !evidenceOk ? 'block_approval' : 'report_only' }));

  const securityCoverage = rows.unresolved.filter(id => id !== 'text');
  const stage3Status: Hom005Opinion['stages']['hom003']['status'] = !binding.hom003Compatible && input.deterministicRound ? 'incompatible' : !boundRound ? input.stageFailure?.stage === 'hom003' ? 'failed' : 'not_run' : securityCoverage.length ? 'partial' : 'completed';
  const stage4Status: Hom005Opinion['stages']['hom004']['status'] = !input.contextualAnalysis ? input.stageFailure?.stage === 'hom004' ? 'failed' : 'not_run' : !binding.hom003Compatible || !binding.hom004Compatible ? 'incompatible' : input.contextualAnalysis.state;

  const confirmedRejection = requirements.some(item => item.state === 'violation_confirmed');
  const mandatoryShortfall = requirements.some(item => item.applicable && item.state === 'insufficient');
  const verdict = resolveOpinionVerdict(requirements, reviewEligible);
  requirements.push(requirement({ ruleId: 'HOM5-APPROVAL', applicable: true,
    state: verdict === 'approved' ? 'satisfied' : verdict === 'review_required' ? 'reviewable' : verdict === 'rejected' ? 'not_applicable' : 'insufficient',
    evidenceRefs: [], findingRefs: [], limitations: verdict === 'approved' ? [] : [verdict === 'rejected' ? 'confirmed_rejection_precedes_approval' : verdict === 'review_required' ? 'human_distributor_decision_remains_separate' : 'mandatory_sufficiency_not_demonstrated'],
    rationaleCode: verdict === 'approved' ? 'all_applicable_requirements_satisfied' : verdict === 'rejected' ? 'approval_not_applicable_after_confirmed_rejection' : verdict === 'review_required' ? 'automated_requirements_satisfied_contextual_review_remains' : 'approval_blocked_by_insufficiency',
    influence: 'report_only' }));

  const hom002Status = input.ingestion.status;
  const analysisStatus: AnalysisStatus = !hasFullObject || (hom002Status === 'refused' && !('receipt' in input.ingestion)) ? 'failed'
    : confirmedRejection && hom002Status === 'rejected' ? 'partial'
      : !boundRound || !boundHom004 || stage3Status !== 'completed' || stage4Status !== 'completed' || mandatoryShortfall ? 'partial' : 'completed';
  const cognitive = boundHom004 ? sanitizeDerived({ summary: boundHom004.summary, summaryState: 'unverified' as const, findings: boundHom004.findings, behaviorAssessments: boundHom004.behaviorAssessments, procedureAssessments: boundHom004.context.procedures,
    investigativeItems: boundHom004.investigativeItems, uncertainties: boundHom004.uncertainties, limitations: boundHom004.limitations,
    provenance: 'sanitized_hom004_subsidiaries_not_independent_truth' as const, withheld: false }, sanitization)
    : { summary: '', summaryState: 'unavailable' as const, findings: [], behaviorAssessments: [], procedureAssessments: [], investigativeItems: [], uncertainties: [], limitations: ['hom004_subsidiaries_unavailable'], provenance: 'sanitized_hom004_subsidiaries_not_independent_truth' as const, withheld: true };
  const contradictionRows: Hom005Opinion['contradictions'] = [];
  const incongruenceRows: Hom005Opinion['incongruences'] = [];
  for (const item of cognitive.investigativeItems) if (item.validationState !== 'validated') {
    const declared = item.declared;
    const sourceRefs = ['fileRefs', 'evidenceRefs', 'deterministicFindingRefs'].flatMap(key => Array.isArray(declared[key]) ? declared[key] as string[] : []);
    incongruenceRows.push({ itemId: safeCode(item.id), elementType: safeCode(item.elementType), validationState: item.validationState, codes: item.incongruences.map(safeCode), sourceRefs });
  }
  const behaviorByTopic = new Map<string, Set<string>>();
  for (const item of cognitive.behaviorAssessments) { const states = behaviorByTopic.get(item.topic) ?? new Set<string>(); states.add(item.state); behaviorByTopic.set(item.topic, states); }
  for (const [topic, states] of behaviorByTopic) if (states.size > 1) contradictionRows.push({ code: 'hom004_behavior_state_conflict', sourceRefs: cognitive.behaviorAssessments.filter(item => item.topic === topic).flatMap(item => item.evidenceRefs), rationaleCode: 'same_context_topic_has_conflicting_model_assessments' });
  const inputEvidenceOk = verifyEvidence(input.deterministicRound);
  const inspectorStatuses = INSPECTORS.map(({ id }) => {
    const result = input.deterministicRound?.results.find(item => item.inspector === id);
    return { id, status: result?.status ?? 'missing', version: result?.version ?? null,
      inputSha256: result?.inputSha256 ?? null, configurationSha256: result?.configurationSha256 ?? null, rulesSha256: result?.rulesSha256 ?? null,
      observedAt: result?.observedAt ?? null, durationMs: result?.durationMs ?? null,
      coverage: result ? { ...result.coverage } : null, coverageProof: coverageProof(result), findingCount: result?.findings.length ?? 0, limitations: result?.limitations.map(safeCode) ?? ['required_inspector_result_missing'],
      evidenceRefs: result?.evidence.map((_, evidenceIndex) => sourceEvidenceId(id, evidenceIndex)) ?? [] };
  });
  const contentLimitations = [...new Set([
    ...input.ingestion.limitations,
    ...(boundRound?.limitations ?? []),
    ...(boundRound?.results.flatMap(item => item.limitations) ?? []),
    ...(boundHom004?.limitations ?? []),
    ...binding.diagnostics,
    ...(boundRound && !evidenceOk ? ['private_evidence_integrity_verification_failed'] : []),
    ...(sanitization.tokenBudgetLimited ? ['gitleaks_redaction_token_budget_reached'] : []),
  ])].map(value => safeCode(value));
  const decision = verdict === 'rejected' ? { ruleId: requirements.find(item => item.state === 'violation_confirmed')!.ruleId, rationaleCode: 'confirmed_policy_violation_precedes_other_states', summary: 'Parecer rejeitado por critério institucional comprovado.' }
    : verdict === 'undetermined' ? { ruleId: requirements.find(item => item.applicable && item.state === 'insufficient')?.ruleId ?? 'HOM5-RESIDUAL', rationaleCode: 'mandatory_sufficiency_not_demonstrated', summary: 'Não há base suficiente para concluir conformidade; as lacunas permanecem explícitas.' }
      : verdict === 'review_required' ? { ruleId: 'HOM5-REVIEW-ELIGIBILITY', rationaleCode: 'eligible_contextual_question_requires_distributor_review', summary: 'Os requisitos automáticos aplicáveis foram demonstrados; há questão contextual rastreável para avaliação do distribuidor.' }
        : { ruleId: 'HOM5-APPROVAL', rationaleCode: 'all_applicable_mandatory_requirements_demonstrated', summary: 'Os requisitos institucionais obrigatórios aplicáveis foram demonstrados sem violação comprovada.' };

  const opinion: Hom005Opinion = {
    schemaVersion: HOM005_SCHEMA_VERSION, inspectionId: input.inspectionId, objectSha256: hasFullObject ? objHash : null,
    policy: { id: HOM005_POLICY_ID, sha256: HOM005_POLICY_SHA256, rules: [...HOM005_RULES] }, generatedAt: input.generatedAt, analysisStatus, verdict, decision,
    sourceLinkage: binding,
    stages: {
      hom002: { status: hom002Status, reason: safeCode(input.ingestion.reason), steps: input.ingestion.steps, skipped: input.ingestion.skipped, limitations: input.ingestion.limitations.map(safeCode),
        inventorySha256: 'evidence' in input.ingestion ? input.ingestion.evidence?.inventorySha256 ?? null : null,
        signature: h2Verified ? 'verified' : explicitSignatureViolation ? 'invalid' : 'not_verified' },
      hom003: { status: stage3Status, inspectors: inspectorStatuses, evidenceIntegrity: input.deterministicRound ? inputEvidenceOk ? 'verified' : 'failed' : 'not_checked', limitations: [...(input.deterministicRound?.limitations.map(safeCode) ?? []), ...(!binding.hom003Compatible && input.deterministicRound ? ['hom003_results_not_used_due_to_source_linkage_failure'] : []), ...(input.stageFailure?.stage === 'hom003' ? [safeCode(input.stageFailure.code)] : [])] },
      hom004: { status: stage4Status, provider: boundHom004?.provider ?? null, model: boundHom004?.model ?? null, procedureCoverage: validProcedureRows,
        limitations: [...(boundHom004?.limitations.map(safeCode) ?? []), ...(sourceMismatch ? ['hom004_result_not_used_due_to_source_linkage_failure'] : []), ...(input.stageFailure?.stage === 'hom004' ? [safeCode(input.stageFailure.code)] : [])] },
    },
    requirements, findings: findings.rows, cognitive, groups: findings.groups, contradictions: contradictionRows, incongruences: incongruenceRows, limitations: contentLimitations,
    sanitization: { applied: sanitization.sensitiveTextTokens.size > 0 || sanitization.sensitivePaths.size > 0, gitleaksFindings: boundRound?.results.find(item => item.inspector === 'gitleaks')?.findings.length ?? 0,
      pathsWithheld: sanitization.sensitivePaths.size, tokenBudgetLimited: sanitization.tokenBudgetLimited },
    coverage: { requiredInspectorIds: rows.required, completeForSecurity: securityCoverage.length === 0 && !!boundRound, ageIndicatorState: !inspectorById.has('text') ? 'unavailable' : inspectorById.get('text')?.status === 'completed' ? 'available' : 'partial', unresolvedRequiredInspectorIds: securityCoverage },
    ageRating: age, humanReviewQuestions: reviewCandidates,
    traceability: { policySha256: HOM005_POLICY_SHA256, sourceResultHashes: { hom002: hashStage(input.ingestion), hom003: hashStage(input.deterministicRound?.results), hom004: hashStage(input.contextualAnalysis) }, summaryCode: decision.rationaleCode,
      metrics: { hom003DurationMs: boundRound?.results.reduce((sum, item) => sum + item.durationMs, 0) ?? null, hom003Budget: boundRound?.budget ?? null,
        hom004DurationMs: boundHom004?.metrics.durationMs ?? null, hom004Budget: boundHom004?.metrics.budget ?? null } },
  };
  if (!isHom005Opinion(opinion)) {
    const violations = (validateSchema.errors ?? []).slice(0, 16).map(error => `${error.instancePath || '/'}:${error.keyword}`);
    throw new Error(`hom005_opinion_schema_invalid:${violations.join(',')}`);
  }
  producedOpinions.set(opinion, stable(opinion));
  return opinion;
}
