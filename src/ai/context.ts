import { createHash } from 'node:crypto';
import type { IngestionResult } from '../ingest.js';
import type { LocalRound } from '../deterministic/local-round.js';
import type { InspectorId } from '../deterministic/contracts.js';
import { posix as posixPath } from 'node:path';
import { HOM004_POLICY_TEXT } from './prompt.js';
import { HOM004_POLICY_VERSION } from './contracts.js';
import { selectProcedures, type ProcedurePlan } from './procedures.js';

export interface AiContextInput {
  inspectionId: string;
  ingestion: IngestionResult;
  round: LocalRound;
  maxContextBytes: number;
  remoteProcessingAuthorized?: boolean;
  localProcessing?: boolean;
  procedurePlan?: ProcedurePlan;
}

export type AiFileDisposition = 'included' | 'included_with_redactions' | 'omitted_binary' | 'omitted_remote_processing_unauthorized' | 'omitted_non_vlg_gitleaks_gate' | 'omitted_context_budget';

export interface AiContextFile {
  fileRef: string;
  path: string;
  sha256: string;
  bytes: number;
  contentType: 'text' | 'binary';
  contentIncluded: boolean;
  contentOmissionReason?: string;
  redactionCount: number;
  disposition: AiFileDisposition;
  truncated: false;
}

export interface BuiltAiContext {
  json: string;
  sha256: string;
  files: AiContextFile[];
  fileByRef: ReadonlyMap<string, { path: string; bytes: Buffer; redactedText: string | null }>;
  evidenceRefs: ReadonlySet<string>;
  deterministicFindingRefs: ReadonlySet<string>;
  sensitivePaths: ReadonlySet<string>;
  sensitiveTextTokens: ReadonlySet<string>;
  limitations: string[];
  includedBytes: number;
  omittedBytes: number;
  findingsIncluded: number;
  findingsOmitted: number;
  redactedFiles: number;
  procedurePlan: ReturnType<typeof selectProcedures>;
  validatedProfile: 'vlg' | 'other';
  remoteProcessingAuthorized: boolean;
  processingMode: 'remote' | 'local' | 'none';
  packageContentTransmissionAllowed: boolean;
}

const PRIVATE_KEY = /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g;
const CREDENTIAL_PATTERNS = [
  /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bASIA[0-9A-Z]{16}\b/g,
  /\bAIza[0-9A-Za-z_-]{30,}\b/g,
  /\bBearer\s+[A-Za-z0-9._~+/-]{20,}={0,2}/gi,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  /\b(?:api[_-]?key|access[_-]?token|client[_-]?secret|password|passwd|secret)\s*[:=]\s*["']?[^\s,"';]{8,}/gi,
];

export function redactSensitiveText(value: string): { text: string; redactions: number } {
  let text = value;
  let redactions = 0;
  text = text.replace(PRIVATE_KEY, () => { redactions++; return '[REDACTED_PRIVATE_KEY]'; });
  for (const pattern of CREDENTIAL_PATTERNS) text = text.replace(pattern, () => { redactions++; return '[REDACTED_SECRET]'; });
  return { text, redactions };
}

export function sanitizePackageDerivedText(value: string, context: Pick<BuiltAiContext, 'sensitiveTextTokens'>): string {
  let text = redactSensitiveText(value).text;
  for (const token of [...context.sensitiveTextTokens].sort((a, b) => b.length - a.length)) {
    if (token.length < 8) continue;
    text = text.replace(new RegExp(token.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'g'), '[REDACTED_GITLEAKS_MATCH]');
  }
  return text.slice(0, 12_000);
}

function sanitizeTree(value: unknown): unknown {
  if (typeof value === 'string') return redactSensitiveText(value).text;
  if (Array.isArray(value)) return value.map(sanitizeTree);
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, sanitizeTree(item)]));
  return value;
}

function decodeText(bytes: Buffer): string | null {
  if (bytes.includes(0)) return null;
  try { return new TextDecoder('utf-8', { fatal: true }).decode(bytes); } catch { return null; }
}

function priority(path: string): number {
  if (/^(manifest\.json|sdp\.json|package\.json|package-lock\.json|Cargo\.lock|go\.sum|requirements\.txt)$/i.test(path)) return 0;
  if (/\.(?:js|mjs|cjs|ts|tsx|jsx|py|go|rs|java|kt|c|cc|cpp|h|hpp|php|rb|swift|sh|html?)$/i.test(path)) return 1;
  if (/\.(?:json|ya?ml|toml|xml|md|txt|csv|css)$/i.test(path)) return 2;
  return 3;
}

function safeEvidenceFinding(inspector: InspectorId, finding: { kind: string; value: string; location: { path: string; line?: number; column?: number }; declared?: boolean }) {
  return { kind: finding.kind, value: inspector === 'gitleaks' ? '[redacted secret indicator]' : redactSensitiveText(finding.value).text,
    location: { ...finding.location, path: redactSensitiveText(finding.location.path).text }, ...(finding.declared === undefined ? {} : { declared: finding.declared }) };
}

function sanitizePackageContent(text: string, lineNumbers: ReadonlySet<number>, forceFileRedaction = false): { text: string; redactions: number } {
  const lines = text.split('\n');
  let redactions = 0;
  if (forceFileRedaction && lineNumbers.size === 0) return { text: '[REDACTED_GITLEAKS_MATCH]', redactions: 1 };
  if (lineNumbers.size > 0) {
    for (const line of lineNumbers) {
      if (!Number.isSafeInteger(line) || line < 1 || line > lines.length) return { text: '[REDACTED_GITLEAKS_MATCH]', redactions: Math.max(1, lineNumbers.size) };
      lines[line - 1] = '[REDACTED_GITLEAKS_MATCH]';
      redactions++;
    }
  }
  const common = redactSensitiveText(lines.join('\n'));
  return { text: common.text, redactions: redactions + common.redactions };
}

function modelPackagePath(path: string, gitleaksPaths: ReadonlySet<string>): string {
  return gitleaksPaths.has(path) ? '[REDACTED_GITLEAKS_PATH]' : redactSensitiveText(path).text;
}

export function buildAiContext(input: AiContextInput): BuiltAiContext {
  if (input.ingestion.status !== 'ready' || input.round.objectSha256 !== input.ingestion.receipt.sha256) throw new Error('hom004_requires_matching_ready_round');
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(input.inspectionId)) throw new TypeError('invalid_inspection_id');
  const files = [...input.round.validatedFiles.entries()].map(([path, bytes], index) => ({ ref: `file-${String(index + 1).padStart(5, '0')}`, path, bytes,
    content: decodeText(bytes), sha256: createHash('sha256').update(bytes).digest('hex'), priority: priority(path) })).sort((a, b) => a.priority - b.priority || a.path.localeCompare(b.path));
  const fileByRef = new Map(files.map(file => [file.ref, { path: file.path, bytes: file.bytes, redactedText: null as string | null }]));
  const gitleaksResult = input.round.results.find(item => item.inspector === 'gitleaks');
  const validatedProfile = input.ingestion.steps.includes('vlg') ? 'vlg' as const : 'other' as const;
  const remoteProcessingAuthorized = input.remoteProcessingAuthorized === true;
  const localProcessing = input.localProcessing === true;
  const secretCoverageComplete = Boolean(gitleaksResult && gitleaksResult.status === 'completed' && gitleaksResult.coverage.skipped === 0 && gitleaksResult.coverage.examined >= files.length);
  const nonVlgGitleaksGatePassed = secretCoverageComplete && gitleaksResult?.findings.length === 0;
  const contentProcessingAllowed = (remoteProcessingAuthorized || localProcessing) && (validatedProfile === 'vlg' || nonVlgGitleaksGatePassed);
  const processingMode = !contentProcessingAllowed ? 'none' as const : remoteProcessingAuthorized ? 'remote' as const : 'local' as const;
  const packageContentTransmissionAllowed = contentProcessingAllowed;
  const gitleaksPaths = new Set(input.round.results.filter(item => item.inspector === 'gitleaks').flatMap(item => item.findings.map(finding => finding.location.path)));
  const gitleaksLines = new Map<string, Set<number>>();
  for (const result of input.round.results.filter(item => item.inspector === 'gitleaks')) for (const finding of result.findings) {
    const lines = gitleaksLines.get(finding.location.path) ?? new Set<number>();
    if (finding.location.line !== undefined) lines.add(finding.location.line);
    gitleaksLines.set(finding.location.path, lines);
  }
  const sensitiveTextTokens = new Set<string>();
  let sensitiveTokenBudgetReached = false;
  for (const [path, lines] of gitleaksLines) {
    if (sensitiveTokenBudgetReached) break;
    const source = files.find(file => file.path === path)?.content;
    if (source === null || source === undefined) continue;
    const sourceLines = source.split('\n');
    for (const lineNumber of lines) {
      const line = sourceLines[lineNumber - 1];
      if (!line) continue;
      for (const token of line.matchAll(/[A-Za-z0-9_./+=-]{8,}/g)) {
        if (sensitiveTextTokens.size >= 256) { sensitiveTokenBudgetReached = true; break; }
        if (token[0].length <= 1024) sensitiveTextTokens.add(token[0]);
        else sensitiveTokenBudgetReached = true;
      }
    }
  }
  const evidenceRefs = new Set<string>();
  const deterministicFindingRefs = new Set<string>();
  const inspectorResults = input.round.results.map(result => ({
    inspector: result.inspector, version: result.version, status: result.status, inputSha256: result.inputSha256,
    configurationSha256: result.configurationSha256, rulesSha256: result.rulesSha256, observedAt: result.observedAt,
    durationMs: result.durationMs, exitCode: result.exitCode ?? null, coverage: { ...result.coverage },
    limitations: result.limitations.map(value => redactSensitiveText(value).text),
    evidence: result.evidence.map((item, index) => {
      const ref = `evidence-${result.inspector}-${String(index + 1).padStart(4, '0')}`;
      evidenceRefs.add(ref); return { ref, sha256: item.sha256, bytes: item.bytes, mediaType: item.mediaType, private: true as const };
    }),
    findings: result.findings.map((finding, index) => {
      const ref = `finding-${result.inspector}-${String(index + 1).padStart(4, '0')}`;
      deterministicFindingRefs.add(ref);
      const flaggedPath = gitleaksPaths.has(finding.location.path);
      return { ref, ...(flaggedPath ? { kind: finding.kind, value: '[redacted secret indicator]', location: { path: '[REDACTED_GITLEAKS_PATH]', ...(finding.location.line === undefined ? {} : { line: finding.location.line }) }, ...(finding.declared === undefined ? {} : { declared: finding.declared }) }
        : safeEvidenceFinding(result.inspector, finding)) };
    }),
  }));
  const filesWithContent: Array<{ fileRef: string; content: string }> = [];
  const contentMeta = new Map<string, { text: string; redactions: number }>();
  const omissionReason = new Map<string, AiFileDisposition>();
  let selectedBytes = 0;
  let contentOmittedBytes = 0;
  let redactedFiles = 0;
  const rawManifest = packageContentTransmissionAllowed ? decodeText(input.round.validatedFiles.get('manifest.json') ?? Buffer.alloc(0)) : null;
  const packageManifest = rawManifest === null ? null : sanitizePackageContent(rawManifest, gitleaksLines.get('manifest.json') ?? new Set(), gitleaksPaths.has('manifest.json')).text;
  let capabilities: unknown = null;
  if (rawManifest && !gitleaksPaths.has('manifest.json')) {
    try { capabilities = sanitizeTree((JSON.parse(rawManifest) as { capabilities?: unknown }).capabilities ?? null); } catch { /* HOM-002 has already validated the manifest. */ }
  }
  const procedurePlan = input.procedurePlan ?? selectProcedures(input.round);
  const refsByPath = new Map(files.map(file => [file.path, file.ref]));
  const relationshipGraph = files.flatMap(file => {
    if (file.content === null) return [];
    const edges: Array<{ fromFileRef: string; toFileRef: string; relation: 'static-import'; confidence: 'observed-in-source' }> = [];
    const imports = file.content.matchAll(/(?:\bfrom\s*|\bimport\s*|\brequire\s*\(|\bimport\s*\()\s*["'](\.{1,2}\/[^"']+)["']/g);
    for (const match of imports) {
      const base = posixPath.normalize(posixPath.join(posixPath.dirname(file.path), match[1]!));
      const candidates = [base, ...['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.json', '/index.js', '/index.ts'].map(suffix => `${base}${suffix}`)];
      const target = candidates.map(path => refsByPath.get(path)).find(Boolean);
      if (target) edges.push({ fromFileRef: file.ref, toFileRef: target, relation: 'static-import', confidence: 'observed-in-source' });
    }
    return edges;
  });
  const contextBase = {
    schemaVersion: 'covil.hom004.context/1.2', validatedProfile, remoteProcessingAuthorized, processingMode, packageContentTransmissionAllowed,
    objectSha256: input.round.objectSha256,
    institutionalInstructions: { version: procedurePlan.instructionsVersion, sha256: procedurePlan.instructionsSha256 },
    selectedProcedures: { catalogVersion: procedurePlan.catalogVersion, groups: procedurePlan.groups,
      procedures: procedurePlan.procedures.map(({ content, ...item }) => ({ ...item, ...(content ? { instructions: content } : {}) })) },
    policy: { version: HOM004_POLICY_VERSION, text: HOM004_POLICY_TEXT },
    ingestion: { state: input.ingestion.status, vlgSignatureVerified: validatedProfile === 'vlg',
      limitations: input.ingestion.limitations.map(value => redactSensitiveText(value).text), inventorySha256: input.ingestion.evidence?.inventorySha256 ?? null,
      ...(validatedProfile === 'vlg' && input.ingestion.evidence?.declaredCreatorId ? { declaredCreatorId: redactSensitiveText(input.ingestion.evidence.declaredCreatorId).text } : {}) },
    package: { manifest: packageManifest ? redactSensitiveText(packageManifest).text : null,
      capabilities,
      inventory: files.map(file => ({ fileRef: file.ref, ...(packageContentTransmissionAllowed ? { path: modelPackagePath(file.path, gitleaksPaths) } : {}), sha256: file.sha256, bytes: file.bytes.length, contentType: file.content === null ? 'binary' : 'text' })),
      relations: { staticImports: packageContentTransmissionAllowed ? relationshipGraph : [], directories: packageContentTransmissionAllowed ? [...new Set(files.filter(file => !gitleaksPaths.has(file.path)).map(file => file.path.includes('/') ? file.path.slice(0, file.path.lastIndexOf('/')) : '.'))].sort().map(directory => ({ directory: redactSensitiveText(directory).text, fileRefs: files.filter(file => !gitleaksPaths.has(file.path) && (file.path.includes('/') ? file.path.slice(0, file.path.lastIndexOf('/')) : '.') === directory).map(file => file.ref) })) : [] },
      metadataTransmission: !remoteProcessingAuthorized && !localProcessing ? 'withheld_processing_not_authorized'
        : validatedProfile === 'vlg' ? `validated_vlg_sanitized_content_${processingMode}; gitleaks_coverage_retained_as_limitation; detector_is_not_universal`
          : packageContentTransmissionAllowed ? 'non_vlg_gitleaks_completed_full_coverage_no_findings; detector_is_not_universal' : 'non_vlg_package_text_withheld_pending_complete_clear_gitleaks_coverage' },
    deterministicInspection: { state: input.round.status, objectSha256: input.round.objectSha256,
      limitations: input.round.limitations.map(value => redactSensitiveText(value).text),
      budget: input.round.budget, results: inspectorResults },
  };
  const encode = (omittedInventoryPaths: boolean) => JSON.stringify({ ...contextBase,
    package: { ...contextBase.package, inventory: contextBase.package.inventory.map(item => omittedInventoryPaths ? { ...item, path: undefined } : item) },
    sourceSelection: { filesWithContent, contentOmittedBytes, contentSelectionIsWholeFileOnly: true },
  });
  // Add complete files in relevance order; never cut a file silently.
  for (const file of files) {
    if (file.content === null) { contentOmittedBytes += file.bytes.length; omissionReason.set(file.ref, 'omitted_binary'); continue; }
    if (!packageContentTransmissionAllowed) {
      const reason: AiFileDisposition = !remoteProcessingAuthorized && !localProcessing ? 'omitted_remote_processing_unauthorized' : 'omitted_non_vlg_gitleaks_gate';
      fileByRef.get(file.ref)!.redactedText = `[WITHHELD_${reason.toUpperCase()}]`;
      contentOmittedBytes += file.bytes.length;
      redactedFiles++;
      omissionReason.set(file.ref, reason);
      continue;
    }
    const { text, redactions } = sanitizePackageContent(file.content, gitleaksLines.get(file.path) ?? new Set(), gitleaksPaths.has(file.path));
    fileByRef.get(file.ref)!.redactedText = text;
    const candidate = { fileRef: file.ref, content: text };
    filesWithContent.push(candidate);
    const serialized = encode(false);
    if (Buffer.byteLength(serialized) > input.maxContextBytes) {
      filesWithContent.pop(); contentOmittedBytes += file.bytes.length; omissionReason.set(file.ref, 'omitted_context_budget'); continue;
    }
    selectedBytes += file.bytes.length;
    contentMeta.set(file.ref, { text, redactions });
    if (redactions > 0) redactedFiles++;
  }
  let json = encode(false);
  const limitations: string[] = [];
  if (contentOmittedBytes > 0) limitations.push('package_content_omitted_due_context_budget_or_binary_content');
  if (redactedFiles > 0) limitations.push('sensitive_source_content_redacted_before_provider_transmission');
  if (!contentProcessingAllowed) limitations.push('package_processing_not_authorized; package_content_not_transmitted');
  if (validatedProfile === 'vlg' && !secretCoverageComplete) limitations.push('gitleaks_coverage_incomplete_or_unknown; sanitized_vlg_analysis_authorized; undetected_secret_risk_remains');
  if (validatedProfile !== 'vlg' && !nonVlgGitleaksGatePassed) limitations.push('non_vlg_content_withheld_pending_complete_clear_gitleaks_coverage');
  if (gitleaksPaths.size > 0) limitations.push('gitleaks_identified_file_lines_masked; unaffected_file_context_preserved');
  if (sensitiveTokenBudgetReached) limitations.push('gitleaks_echo_scrub_token_budget_reached; source_lines_remain_fully_masked');
  if (gitleaksPaths.has('manifest.json')) limitations.push('manifest_capabilities_omitted_because_manifest_contains_gitleaks_finding');
  if (input.round.results.some(result => result.findings.length > 0)) limitations.push('model_interpretations_are_not_deterministic_findings');
  if (Buffer.byteLength(json) > input.maxContextBytes) {
    json = encode(true);
    limitations.push('inventory_paths_compacted_to_stable_file_refs_due_context_budget');
  }
  if (Buffer.byteLength(json) > input.maxContextBytes) throw new Error('hom004_context_metadata_exceeds_budget');
  return { json, sha256: createHash('sha256').update(json).digest('hex'), files: files.map(file => {
    const content = contentMeta.get(file.ref);
    const disposition: AiFileDisposition = content ? content.redactions > 0 ? 'included_with_redactions' : 'included'
      : omissionReason.get(file.ref) ?? 'omitted_binary';
    return { fileRef: file.ref, path: modelPackagePath(file.path, gitleaksPaths), sha256: file.sha256, bytes: file.bytes.length,
      contentType: file.content === null ? 'binary' : 'text', contentIncluded: content !== undefined, disposition, truncated: false as const,
      ...(content === undefined ? { contentOmissionReason: disposition } : {}), redactionCount: content?.redactions ?? 0 };
  }), fileByRef, evidenceRefs, deterministicFindingRefs, limitations, includedBytes: selectedBytes, omittedBytes: contentOmittedBytes,
    findingsIncluded: input.round.results.reduce((sum, result) => sum + result.findings.length, 0), findingsOmitted: 0, redactedFiles, procedurePlan,
    validatedProfile, remoteProcessingAuthorized, processingMode, packageContentTransmissionAllowed, sensitivePaths: gitleaksPaths, sensitiveTextTokens };
}

export function sanitizeModelText(value: string): string { return redactSensitiveText(value).text.slice(0, 12_000); }
