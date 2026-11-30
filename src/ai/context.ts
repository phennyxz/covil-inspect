import { createHash } from 'node:crypto';
import type { IngestionResult } from '../ingest.js';
import type { LocalRound } from '../deterministic/local-round.js';
import type { InspectorId } from '../deterministic/contracts.js';
import { HOM004_POLICY_TEXT } from './prompt.js';

export interface AiContextInput {
  inspectionId: string;
  ingestion: IngestionResult;
  round: LocalRound;
  maxContextBytes: number;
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
  const gitleaksPaths = new Set(input.round.results.filter(item => item.inspector === 'gitleaks').flatMap(item => item.findings.map(finding => finding.location.path)));
  const evidenceRefs = new Set<string>();
  const deterministicFindingRefs = new Set<string>();
  const inspectorResults = input.round.results.map(result => ({
    inspector: result.inspector, version: result.version, status: result.status, inputSha256: result.inputSha256,
    configurationSha256: result.configurationSha256, rulesSha256: result.rulesSha256, observedAt: result.observedAt,
    durationMs: result.durationMs, exitCode: result.exitCode ?? null, coverage: result.coverage, limitations: result.limitations,
    evidence: result.evidence.map((item, index) => {
      const ref = `evidence-${result.inspector}-${String(index + 1).padStart(4, '0')}`;
      evidenceRefs.add(ref); return { ref, sha256: item.sha256, bytes: item.bytes, mediaType: item.mediaType, private: true as const };
    }),
    findings: result.findings.map((finding, index) => {
      const ref = `finding-${result.inspector}-${String(index + 1).padStart(4, '0')}`;
      deterministicFindingRefs.add(ref); return { ref, ...safeEvidenceFinding(result.inspector, finding) };
    }),
  }));
  const filesWithContent: Array<{ fileRef: string; content: string }> = [];
  const contentMeta = new Map<string, { text: string; redactions: number }>();
  let selectedBytes = 0;
  let contentOmittedBytes = 0;
  let redactedFiles = 0;
  const packageManifest = decodeText(input.round.validatedFiles.get('manifest.json') ?? Buffer.alloc(0));
  let capabilities: unknown = null;
  if (packageManifest) {
    try { capabilities = sanitizeTree((JSON.parse(packageManifest) as { capabilities?: unknown }).capabilities ?? null); } catch { /* HOM-002 has already validated the manifest. */ }
  }
  const contextBase = {
    schemaVersion: 'covil.hom004.context/1.0', inspectionId: input.inspectionId, objectSha256: input.round.objectSha256,
    policy: { version: 'covil-inspection-policy/1.0', text: HOM004_POLICY_TEXT },
    ingestion: { state: input.ingestion.status, reason: input.ingestion.reason, steps: input.ingestion.steps, skipped: input.ingestion.skipped, limitations: input.ingestion.limitations,
      inventorySha256: input.ingestion.evidence?.inventorySha256 ?? null, signatureKeyId: input.ingestion.evidence?.keyId ?? null, declaredCreatorId: input.ingestion.evidence?.declaredCreatorId ?? null },
    package: { manifest: packageManifest ? redactSensitiveText(packageManifest).text : null,
      capabilities,
      inventory: files.map(file => ({ fileRef: file.ref, path: redactSensitiveText(file.path).text, sha256: file.sha256, bytes: file.bytes.length, contentType: file.content === null ? 'binary' : 'text' })),
      relations: [...new Set(files.map(file => file.path.includes('/') ? file.path.slice(0, file.path.lastIndexOf('/')) : '.'))].sort().map(directory => ({ directory: redactSensitiveText(directory).text, fileRefs: files.filter(file => (file.path.includes('/') ? file.path.slice(0, file.path.lastIndexOf('/')) : '.') === directory).map(file => file.ref) })) },
    deterministicInspection: { state: input.round.status, objectSha256: input.round.objectSha256, limitations: input.round.limitations, budget: input.round.budget, results: inspectorResults },
  };
  const encode = (omittedInventoryPaths: boolean) => JSON.stringify({ ...contextBase,
    package: { ...contextBase.package, inventory: contextBase.package.inventory.map(item => omittedInventoryPaths ? { ...item, path: undefined } : item) },
    sourceSelection: { filesWithContent, contentOmittedBytes, contentSelectionIsWholeFileOnly: true },
  });
  // Add complete files in relevance order; never cut a file silently.
  for (const file of files) {
    if (file.content === null) { contentOmittedBytes += file.bytes.length; continue; }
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
  if (input.round.results.some(result => result.findings.length > 0)) limitations.push('model_interpretations_are_not_deterministic_findings');
  if (Buffer.byteLength(json) > input.maxContextBytes) {
    json = encode(true);
    limitations.push('inventory_paths_compacted_to_stable_file_refs_due_context_budget');
  }
  if (Buffer.byteLength(json) > input.maxContextBytes) throw new Error('hom004_context_metadata_exceeds_budget');
  return { json, sha256: createHash('sha256').update(json).digest('hex'), files: files.map(file => {
    const content = contentMeta.get(file.ref);
    return { fileRef: file.ref, path: file.path, sha256: file.sha256, bytes: file.bytes.length, contentType: file.content === null ? 'binary' : 'text', contentIncluded: content !== undefined,
      ...(content === undefined ? { contentOmissionReason: file.content === null ? 'binary_or_invalid_utf8' : 'context_budget' } : {}), redactionCount: content?.redactions ?? (gitleaksPaths.has(file.path) ? 1 : 0) };
  }), fileByRef, evidenceRefs, deterministicFindingRefs, limitations, includedBytes: selectedBytes, omittedBytes: contentOmittedBytes,
    findingsIncluded: input.round.results.reduce((sum, result) => sum + result.findings.length, 0), findingsOmitted: 0, redactedFiles };
}

export function sanitizeModelText(value: string): string { return redactSensitiveText(value).text.slice(0, 12_000); }
