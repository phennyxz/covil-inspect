import { createHash } from 'node:crypto';
import type { IngestionResult } from '../ingest.js';
import type { LocalRound } from '../deterministic/local-round.js';
import type { InspectorId } from '../deterministic/contracts.js';
import { posix as posixPath } from 'node:path';
import { HOM004_POLICY_TEXT } from './prompt.js';
import { selectProcedures, type ProcedurePlan } from './procedures.js';

export interface AiContextInput {
  inspectionId: string;
  ingestion: IngestionResult;
  round: LocalRound;
  maxContextBytes: number;
  procedurePlan?: ProcedurePlan;
}

export interface AiContextFile {
  fileRef: string;
  path: string;
  sha256: string;
  bytes: number;
  contentType: 'text' | 'binary';
  contentIncluded: boolean;
  contentOmissionReason?: string;
  redactionCount: number;
}

export interface BuiltAiContext {
  json: string;
  sha256: string;
  files: AiContextFile[];
  fileByRef: ReadonlyMap<string, { path: string; bytes: Buffer; redactedText: string | null }>;
  evidenceRefs: ReadonlySet<string>;
  deterministicFindingRefs: ReadonlySet<string>;
  limitations: string[];
  includedBytes: number;
  omittedBytes: number;
  findingsIncluded: number;
  findingsOmitted: number;
  redactedFiles: number;
  procedurePlan: ReturnType<typeof selectProcedures>;
  packageTextTransmissionAllowed: boolean;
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

export function buildAiContext(input: AiContextInput): BuiltAiContext {
  if (input.ingestion.status !== 'ready' || input.round.objectSha256 !== input.ingestion.receipt.sha256) throw new Error('hom004_requires_matching_ready_round');
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(input.inspectionId)) throw new TypeError('invalid_inspection_id');
  const files = [...input.round.validatedFiles.entries()].map(([path, bytes], index) => ({ ref: `file-${String(index + 1).padStart(5, '0')}`, path, bytes,
    content: decodeText(bytes), sha256: createHash('sha256').update(bytes).digest('hex'), priority: priority(path) })).sort((a, b) => a.priority - b.priority || a.path.localeCompare(b.path));
  const fileByRef = new Map(files.map(file => [file.ref, { path: file.path, bytes: file.bytes, redactedText: null as string | null }]));
  const refByPath = new Map(files.map(file => [file.path, file.ref]));
  const gitleaksResult = input.round.results.find(item => item.inspector === 'gitleaks');
  const secretCoverageComplete = Boolean(gitleaksResult && gitleaksResult.status === 'completed' && gitleaksResult.coverage.skipped === 0 && gitleaksResult.coverage.examined >= files.length);
  const canTransmitPackageText = secretCoverageComplete && gitleaksResult?.findings.length === 0;
  const gitleaksPaths = new Set(input.round.results.filter(item => item.inspector === 'gitleaks').flatMap(item => item.findings.map(finding => finding.location.path)));
  const evidenceRefs = new Set<string>();
  const deterministicFindingRefs = new Set<string>();
  const inspectorResults = input.round.results.map(result => ({
    inspector: result.inspector, version: result.version, status: result.status, inputSha256: result.inputSha256,
    configurationSha256: result.configurationSha256, rulesSha256: result.rulesSha256, observedAt: result.observedAt,
    durationMs: result.durationMs, exitCode: result.exitCode ?? null, coverage: { ...result.coverage, basis: canTransmitPackageText ? result.coverage.basis : 'unknown' },
    limitations: canTransmitPackageText ? result.limitations.map(value => redactSensitiveText(value).text) : result.limitations.map(() => 'inspector_detail_withheld_pending_gitleaks_clear_coverage'),
    evidence: result.evidence.map((item, index) => {
      const ref = `evidence-${result.inspector}-${String(index + 1).padStart(4, '0')}`;
      evidenceRefs.add(ref); return { ref, sha256: item.sha256, bytes: item.bytes, mediaType: item.mediaType, private: true as const };
    }),
    findings: result.findings.map((finding, index) => {
      const ref = `finding-${result.inspector}-${String(index + 1).padStart(4, '0')}`;
      deterministicFindingRefs.add(ref);
      const flaggedPath = gitleaksPaths.has(finding.location.path);
      return { ref, ...(!canTransmitPackageText || flaggedPath ? { kind: '[withheld indicator]', value: '[withheld: sensitive finding or Gitleaks coverage incomplete]', location: { path: flaggedPath ? refByPath.get(finding.location.path) ?? 'withheld' : 'withheld', ...(finding.location.line === undefined ? {} : { line: finding.location.line }) }, ...(finding.declared === undefined ? {} : { declared: finding.declared }) } : safeEvidenceFinding(result.inspector, finding)) };
    }),
  }));
  const filesWithContent: Array<{ fileRef: string; content: string }> = [];
  const contentMeta = new Map<string, { text: string; redactions: number }>();
  let selectedBytes = 0;
  let contentOmittedBytes = 0;
  let redactedFiles = 0;
  const packageManifest = canTransmitPackageText ? decodeText(input.round.validatedFiles.get('manifest.json') ?? Buffer.alloc(0)) : null;
  let capabilities: unknown = null;
  if (packageManifest) {
    try { capabilities = sanitizeTree((JSON.parse(packageManifest) as { capabilities?: unknown }).capabilities ?? null); } catch { /* HOM-002 has already validated the manifest. */ }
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
    schemaVersion: 'covil.hom004.context/1.0', inspectionId: input.inspectionId, objectSha256: input.round.objectSha256,
    institutionalInstructions: { version: procedurePlan.instructionsVersion, sha256: procedurePlan.instructionsSha256 },
    selectedProcedures: { catalogVersion: procedurePlan.catalogVersion, groups: procedurePlan.groups,
      procedures: procedurePlan.procedures.map(({ content, ...item }) => ({ ...item, ...(content ? { instructions: content } : {}) })) },
    policy: { version: 'covil-inspection-policy/1.0', text: HOM004_POLICY_TEXT },
    ingestion: { state: input.ingestion.status, ...(canTransmitPackageText ? { reason: input.ingestion.reason, steps: input.ingestion.steps, skipped: input.ingestion.skipped } : {}),
      limitations: canTransmitPackageText ? input.ingestion.limitations.map(value => redactSensitiveText(value).text) : ['package_metadata_withheld_pending_complete_clear_gitleaks_coverage'],
      inventorySha256: input.ingestion.evidence?.inventorySha256 ?? null, ...(canTransmitPackageText ? { signatureKeyId: input.ingestion.evidence?.keyId ?? null, declaredCreatorId: input.ingestion.evidence?.declaredCreatorId ?? null } : {}) },
    package: { manifest: packageManifest ? redactSensitiveText(packageManifest).text : null,
      capabilities,
      inventory: files.map(file => ({ fileRef: file.ref, ...(canTransmitPackageText ? { path: redactSensitiveText(file.path).text } : {}), sha256: file.sha256, bytes: file.bytes.length, contentType: file.content === null ? 'binary' : 'text' })),
      relations: { staticImports: relationshipGraph, directories: canTransmitPackageText ? [...new Set(files.map(file => file.path.includes('/') ? file.path.slice(0, file.path.lastIndexOf('/')) : '.'))].sort().map(directory => ({ directory: redactSensitiveText(directory).text, fileRefs: files.filter(file => (file.path.includes('/') ? file.path.slice(0, file.path.lastIndexOf('/')) : '.') === directory).map(file => file.ref) })) : [] },
      metadataTransmission: canTransmitPackageText ? 'gitleaks_completed_full_coverage_no_findings; detector_is_not_universal' : 'package_derived_free_text_withheld_pending_complete_clear_gitleaks_coverage' },
    deterministicInspection: { state: input.round.status, objectSha256: input.round.objectSha256,
      limitations: canTransmitPackageText ? input.round.limitations.map(value => redactSensitiveText(value).text) : ['deterministic_free_text_withheld_pending_complete_clear_gitleaks_coverage'],
      budget: input.round.budget, results: inspectorResults },
  };
  const encode = (omittedInventoryPaths: boolean) => JSON.stringify({ ...contextBase,
    package: { ...contextBase.package, inventory: contextBase.package.inventory.map(item => omittedInventoryPaths ? { ...item, path: undefined } : item) },
    sourceSelection: { filesWithContent, contentOmittedBytes, contentSelectionIsWholeFileOnly: true },
  });
  // Add complete files in relevance order; never cut a file silently.
  for (const file of files) {
    if (file.content === null) { contentOmittedBytes += file.bytes.length; continue; }
    if (!canTransmitPackageText) {
      fileByRef.get(file.ref)!.redactedText = '[WITHHELD_GITLEAKS_COVERAGE_OR_FINDING]';
      contentOmittedBytes += file.bytes.length;
      redactedFiles++;
      continue;
    }
    let text = file.content;
    let redactions = 0;
    if (gitleaksPaths.has(file.path)) { text = '[REDACTED_FILE_WITH_GITLEAKS_FINDING]'; redactions++; }
    else { const result = redactSensitiveText(text); text = result.text; redactions = result.redactions; }
    fileByRef.get(file.ref)!.redactedText = text;
    const candidate = { fileRef: file.ref, content: text };
    filesWithContent.push(candidate);
    const serialized = encode(false);
    if (Buffer.byteLength(serialized) > input.maxContextBytes) {
      filesWithContent.pop(); contentOmittedBytes += file.bytes.length; continue;
    }
    selectedBytes += file.bytes.length;
    contentMeta.set(file.ref, { text, redactions });
    if (redactions > 0) redactedFiles++;
  }
  let json = encode(false);
  const limitations: string[] = [];
  if (contentOmittedBytes > 0) limitations.push('package_content_omitted_due_context_budget_or_binary_content');
  if (redactedFiles > 0) limitations.push('sensitive_source_content_redacted_before_provider_transmission');
  if (!canTransmitPackageText) limitations.push('remote_source_and_package_metadata_withheld_until_gitleaks_completes_full_file_coverage_with_zero_findings; secret_detection_is_not_universal');
  if (input.round.results.some(result => result.findings.length > 0)) limitations.push('model_interpretations_are_not_deterministic_findings');
  if (Buffer.byteLength(json) > input.maxContextBytes) {
    json = encode(true);
    limitations.push('inventory_paths_compacted_to_stable_file_refs_due_context_budget');
  }
  if (Buffer.byteLength(json) > input.maxContextBytes) throw new Error('hom004_context_metadata_exceeds_budget');
  return { json, sha256: createHash('sha256').update(json).digest('hex'), files: files.map(file => {
    const content = contentMeta.get(file.ref);
    return { fileRef: file.ref, path: file.path, sha256: file.sha256, bytes: file.bytes.length, contentType: file.content === null ? 'binary' : 'text', contentIncluded: content !== undefined,
      ...(content === undefined ? { contentOmissionReason: file.content === null ? 'binary_or_invalid_utf8' : !canTransmitPackageText ? 'gitleaks_coverage_or_findings' : 'context_budget' } : {}),
      redactionCount: content?.redactions ?? (!canTransmitPackageText || gitleaksPaths.has(file.path) ? 1 : 0) };
  }), fileByRef, evidenceRefs, deterministicFindingRefs, limitations, includedBytes: selectedBytes, omittedBytes: contentOmittedBytes,
    findingsIncluded: input.round.results.reduce((sum, result) => sum + result.findings.length, 0), findingsOmitted: 0, redactedFiles, procedurePlan,
    packageTextTransmissionAllowed: canTransmitPackageText };
}

export function sanitizeModelText(value: string): string { return redactSensitiveText(value).text.slice(0, 12_000); }
