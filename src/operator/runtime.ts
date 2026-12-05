import { createHash, createPublicKey } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, open } from 'node:fs/promises';
import { spawn } from 'node:child_process';
import { dirname, join, resolve } from 'node:path';
import { CovilCa } from '../covil-ca.js';
import { VertexGeminiProvider } from '../ai/vertex-provider.js';
import type { AiProvider, GeminiConfiguration } from '../ai/contracts.js';
import { DEFAULT_GEMINI_CONFIGURATION, validateGeminiConfiguration } from '../ai/contracts.js';
import type { LocalRound } from '../deterministic/local-round.js';
import type { EvidenceStore } from '../deterministic/evidence-store.js';
import type { InspectorResult } from '../deterministic/contracts.js';
import { isHom005Opinion, verifyHom005Provenance, type Hom005Opinion, type OpinionInput } from '../hom005.js';
import { ingest, type IngestionResult } from '../ingest.js';
import { readQuarantine } from '../receive.js';
import { readZip } from '../zip.js';
import type { OpinionKeyLookup, OpinionVerification } from '../hom006.js';
import { normalizeEd25519PublicKey, remoteProcessingAllowed, OperatorStore, type OperatorSettings, type OperatorRunRecord } from './store.js';

const REPOSITORY_ROOT = resolve(dirname(new URL(import.meta.url).pathname), '../../..');
const SCANNER_CONFIG_KEYS = new Set(['COVIL_INSPECT_DATA_HOME','COVIL_CLAMAV_DB','COVIL_CLAMAV_CERTS','COVIL_YARA_RULES','COVIL_YARA_RULES_LICENSE','COVIL_OSV_DB','COVIL_RETIRE_DB','COVIL_SEMGREP_RULES','COVIL_SEMGREP_RULES_LICENSE']);

export interface OperatorProgress { stage: string; state: string; code?: string; inspector?: string; version?: string; durationMs?: number; findings?: number }
export interface OperatorInspectionResult {
  state: 'completed' | 'partial' | 'failed';
  opinion: Hom005Opinion;
  inspectorSummaries: InspectorResult[];
  evidenceStore?: EvidenceStore;
  privateSource: StoredProvenance;
}

export interface StoredProvenance {
  ingestion: IngestionResult;
  deterministicRound: null | {
    status: 'partial'; inspectionId: string | null; objectSha256: string;
    capabilityAnalysis: unknown; textAnalysis: unknown; dictionaryVersion: string;
    results: InspectorResult[]; limitations: string[]; budget: unknown;
  };
  contextualAnalysis?: unknown;
  stageFailure?: { stage: 'hom003' | 'hom004'; code: string };
  generatedAt: string;
}

function safeErrorCode(error: unknown, fallback: string): string {
  return error instanceof Error && /^[a-z][a-z0-9_.:-]{2,100}$/.test(error.message) ? error.message : fallback;
}

export async function readScannerEnvironment(home: string): Promise<NodeJS.ProcessEnv> {
  const path = join(home, '.local', 'share', 'covil-inspect', 'scanner-data.env');
  let file;
  try { file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK); }
  catch (error) { if ((error as NodeJS.ErrnoException).code === 'ENOENT') return Object.fromEntries([...SCANNER_CONFIG_KEYS].filter(key => process.env[key] !== undefined).map(key => [key, process.env[key]])); throw new Error('scanner_data_configuration_unavailable'); }
  try {
    const info = await file.stat();
    if (!info.isFile() || info.size > 16_384 || (info.mode & 0o077) !== 0 || (typeof process.getuid === 'function' && info.uid !== process.getuid())) throw new Error('scanner_data_configuration_permissions_invalid');
    const bytes = Buffer.alloc(info.size); let offset = 0;
    while (offset < bytes.length) { const row = await file.read(bytes, offset, bytes.length - offset, offset); if (!row.bytesRead) throw new Error('scanner_data_configuration_truncated'); offset += row.bytesRead; }
    const after = await file.stat();
    if (after.ino !== info.ino || after.size !== info.size || after.mtimeMs !== info.mtimeMs || after.ctimeMs !== info.ctimeMs) throw new Error('scanner_data_configuration_changed');
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    const result: NodeJS.ProcessEnv = {};
    for (const line of text.split('\n')) {
      if (!line || line.startsWith('#')) continue;
      const separator = line.indexOf('=');
      if (separator < 1) throw new Error('scanner_data_configuration_invalid');
      const key = line.slice(0, separator), value = line.slice(separator + 1);
      if (!SCANNER_CONFIG_KEYS.has(key) || /[\r\n\0]/.test(value)) throw new Error('scanner_data_configuration_invalid');
      result[key] = value;
    }
    for (const key of SCANNER_CONFIG_KEYS) if (process.env[key] !== undefined) result[key] = process.env[key];
    return result;
  } finally { await file.close(); }
}

function buildGeminiConfiguration(settings: OperatorSettings, remoteProcessingAuthorized: boolean): GeminiConfiguration {
  return validateGeminiConfiguration({ project: settings.vertexProject, location: settings.vertexLocation, model: settings.vertexModel,
    requestTimeoutMs: settings.requestTimeoutMs, maxWallMs: settings.maxWallMs, maxInputTokens: settings.maxInputTokens,
    maxOutputTokens: settings.maxOutputTokens, maxTotalOutputTokens: settings.maxTotalOutputTokens,
    maxGenerationCalls: settings.maxGenerationCalls, maxRetries: settings.maxRetries,
    maxComplementaryAnalyses: settings.maxComplementaryAnalyses, maxContextBytes: settings.maxContextBytes,
    maxEstimatedCostUsd: settings.maxEstimatedCostUsd, remoteProcessingAuthorized });
}

function providerFor(settings: OperatorSettings): AiProvider {
  if (!settings.vertexProject) return { providerId: 'vertex-ai', modelId: settings.vertexModel, async countTokens() { throw new Error('provider_not_configured'); }, async generate() { throw new Error('provider_not_configured'); } };
  const config = buildGeminiConfiguration(settings, false);
  return new VertexGeminiProvider(config);
}

function snapshotRound(round: LocalRound | null): StoredProvenance['deterministicRound'] {
  if (!round) return null;
  return { status: round.status, inspectionId: round.inspectionId, objectSha256: round.objectSha256,
    capabilityAnalysis: round.capabilityAnalysis, textAnalysis: round.textAnalysis, dictionaryVersion: round.dictionaryVersion,
    results: round.results, limitations: round.limitations, budget: round.budget };
}

export class OperatorRuntime {
  constructor(readonly store: OperatorStore) {}

  async probeVertex(settings: OperatorSettings) {
    const configuration = buildGeminiConfiguration(settings, false);
    const provider = new VertexGeminiProvider(configuration);
    try {
      const tokens = await provider.countTokens([{role:'user',parts:[{text:'COVIL connectivity test. No package data.'}]}], false, AbortSignal.timeout(provider.configuration.requestTimeoutMs));
      return {status:'verified', model:configuration.model, tokens, generationCalls:0};
    } catch (error) {
      const status = (error as {status?: unknown})?.status;
      return {status:'failed', model:configuration.model, httpStatus:typeof status === 'number' ? status : null, code:status === 401 ? 'vertex_authentication_failed' : status === 403 ? 'vertex_permission_denied' : status === 404 ? 'vertex_model_or_endpoint_not_found' : status === 400 ? 'vertex_request_invalid' : 'vertex_count_tokens_failed', generationCalls:0};
    }
  }

  async probeCa(baseUrl: string, input: string, expectedSubject = '', format = 'auto') {
    const ca = new CovilCa(new URL(baseUrl));
    const value = input.trim();
    if (!value) throw new Error('ca_key_required');
    const hex = /^[0-9a-fA-F]{64}$/;
    const id = /^ed25519-sha256:[0-9a-f]{64}$/;
    if (format === 'auto') {
      if (hex.test(value)) throw new Error('ca_key_format_ambiguous');
      format = id.test(value) ? 'key-id' : value.startsWith('-----BEGIN PUBLIC KEY-----') ? 'pem' : 'base64url';
    }
    if (!(format === 'key-id' && id.test(value) || (format === 'fingerprint' || format === 'hex') && hex.test(value) || format === 'pem' && value.startsWith('-----BEGIN PUBLIC KEY-----') || format === 'base64url' && /^[A-Za-z0-9_-]{43}$/.test(value))) throw new Error('ca_key_format_invalid');
    const pem = format === 'key-id' || format === 'fingerprint' ? '' : normalizeEd25519PublicKey(value);
    const keyId = pem ? 'ed25519-sha256:' + createHash('sha256').update(createPublicKey(pem).export({type:'spki',format:'der'}).subarray(-32)).digest('hex') : format === 'fingerprint' ? 'ed25519-sha256:' + value.toLowerCase() : value;
    const result = await ca.lookup(keyId);
    if (result.status !== 'found') return {status:result.status,keyId};
    const subjectMatches = !expectedSubject || expectedSubject === result.subjectId || 'subject:' + expectedSubject === result.subjectId;
    return {status:result.state === 'active' && subjectMatches ? 'verified' : 'not_verified', keyId, subjectId:result.subjectId, keyState:result.state, subjectMatches, publicKeyPem:result.publicKey.export({type:'spki',format:'pem'}).toString()};
  }

  async diagnose(): Promise<Record<string, unknown>> {
    const settings = await this.store.getSettings();
    let scannerConfig: NodeJS.ProcessEnv = {}, scannerConfigurationError: string | null = null;
    try { scannerConfig = await readScannerEnvironment(this.store.paths.home); } catch (error) { scannerConfigurationError = safeErrorCode(error, 'scanner_data_configuration_invalid'); }
    const dependencyCheck = await runDiagnosticScript(REPOSITORY_ROOT, scannerConfig, this.store.paths.home);
    const adcPath = process.env.GOOGLE_APPLICATION_CREDENTIALS;
    let adc = 'not_detected';
    if (adcPath) { try { const info = await lstat(adcPath); adc = info.isFile() && !info.isSymbolicLink() ? 'credential_file_present_not_validated' : 'credential_file_unavailable'; } catch { adc = 'credential_file_unavailable'; } }
    else { try { const info = await lstat(join(this.store.paths.home, '.config/gcloud/application_default_credentials.json')); adc = info.isFile() && !info.isSymbolicLink() ? 'credential_file_present_not_validated' : 'credential_file_unavailable'; } catch { adc = 'credential_file_unavailable'; } }
    const components = ['clamav','yara','osv-scanner','gitleaks','retirejs','semgrep','covil-ast','text'];
    return { generatedAt: new Date().toISOString(), platform: process.platform, architecture: process.arch, nodeVersion: process.version,
      dependencyCheck, inspectors: components.map(id => inspectorDiagnostic(dependencyCheck.output, id)),
      scannerDataConfiguration: { available: Object.keys(scannerConfig).length > 0, entries: Object.keys(scannerConfig).length, error: scannerConfigurationError },
      vertex: { configured: Boolean(settings.vertexProject), project: settings.vertexProject || null, location: settings.vertexLocation, model: settings.vertexModel,
        adcState: adc, apiCallsMade: 0, usageLimits: { maxInputTokens: settings.maxInputTokens, maxOutputTokensPerCall: settings.maxOutputTokens,
          maxTotalOutputTokens: settings.maxTotalOutputTokens, maxGenerationCalls: settings.maxGenerationCalls, maxRetries: settings.maxRetries,
          maxComplementaryAnalyses: settings.maxComplementaryAnalyses, maxEstimatedCostUsd: settings.maxEstimatedCostUsd },
        remoteProcessingEnvironmentAuthorization: remoteProcessingAllowed(settings), remoteProcessingEnabled: settings.remoteProcessingEnabled, remoteProcessingPolicy: process.env.COVIL_HOM004_REMOTE_PROCESSING_AUTHORIZED === undefined ? 'local_preference' : process.env.COVIL_HOM004_REMOTE_PROCESSING_AUTHORIZED === '1' ? 'environment_allowed' : 'environment_denied' },
      ca: { configured: Boolean(settings.caBaseUrl), status: settings.caBaseUrl ? 'configured_not_probed' : 'not_configured', apiCallsMade: 0 },
      externalSigning: { available: Boolean(settings.issuerPublicKeyPem), walletApplicationIntegration: 'not_operationally_validated' } };
  }

  async ingestPackage(input: { bytes: AsyncIterable<Uint8Array>; progress: (event: OperatorProgress) => void }): Promise<IngestionResult> {
    const settings = await this.store.getSettings();
    const ca = settings.caBaseUrl ? new CovilCa(new URL(settings.caBaseUrl)) : { lookup: async () => ({ status: 'unavailable' as const }) };
    input.progress({ stage: 'hom002', state: 'started' });
    const ingestion = await ingest(input.bytes, this.store.paths.quarantine, ca);
    input.progress({ stage: 'hom002', state: ingestion.status, code: ingestion.reason });
    return ingestion;
  }

  async inspectIngested(input: { id: string; ingestion: IngestionResult; remoteProcessingAuthorized: boolean; signal: AbortSignal; progress: (event: OperatorProgress) => void }): Promise<OperatorInspectionResult> {
    const settings = await this.store.getSettings();
    const scannerEnv: NodeJS.ProcessEnv = await readScannerEnvironment(this.store.paths.home);
    const ingestion = input.ingestion;
    const configuration = settings.vertexProject ? buildGeminiConfiguration(settings, input.remoteProcessingAuthorized && remoteProcessingAllowed(settings)) : {
      ...DEFAULT_GEMINI_CONFIGURATION, project: '', location: settings.vertexLocation, model: settings.vertexModel,
      remoteProcessingAuthorized: input.remoteProcessingAuthorized && remoteProcessingAllowed(settings),
    };
    const yaraRules = scannerEnv.COVIL_YARA_RULES ? { path: scannerEnv.COVIL_YARA_RULES, license: scannerEnv.COVIL_YARA_RULES_LICENSE ?? '' } : undefined;
    const externalTools = {
      clamav: { databaseDirectory: scannerEnv.COVIL_CLAMAV_DB ?? '', certificateDirectory: scannerEnv.COVIL_CLAMAV_CERTS ?? '' },
      osv: { databaseDirectory: scannerEnv.COVIL_OSV_DB ?? '' }, gitleaks: true as const,
      retirejs: { databaseDirectory: scannerEnv.COVIL_RETIRE_DB ?? '' },
      semgrep: { rulesFile: scannerEnv.COVIL_SEMGREP_RULES ?? '', license: scannerEnv.COVIL_SEMGREP_RULES_LICENSE ?? '' },
    };
    const provider = providerFor(settings);
    let pipelineStageFailure: { stage: 'hom003' | 'hom004'; code: string } | undefined;
    const pipeline = await import('../ai/pipeline.js').then(({ runHom004Pipeline }) => runHom004Pipeline({ inspectionId: input.id,
      ingestion, quarantineDirectory: this.store.paths.quarantine, provider, configuration,
      deterministicOptions: { ...(yaraRules ? { yaraRules } : {}), externalTools }, signal: input.signal,
      onInspectorObservation: event => input.progress(event.state === 'started' ? { stage: 'hom003', state: 'inspector_started', inspector: event.inspector } : {
        stage: 'hom003', state: event.result.status, inspector: event.inspector, version: event.result.version,
        durationMs: Math.round(event.result.durationMs), findings: event.result.findings.length }),
      onStageObservation: event => {
        if (event.stage === 'hom003_failed') pipelineStageFailure = { stage: 'hom003', code: event.failure ?? 'hom003_failed' };
        if (event.stage === 'hom004_completed' && event.failure) pipelineStageFailure = { stage: 'hom004', code: event.failure };
        input.progress({ stage: event.stage.replace('_', '-'), state: event.failure || event.stage.endsWith('failed') ? 'failed' : event.stage.endsWith('completed') ? 'completed' : 'started', ...(event.failure ? { code: event.failure } : {}) });
      } }));
    const round = pipeline.deterministicRound;
    if (round) {
      for (const reference of round.evidenceStore.listReferences()) await this.store.saveEvidence(input.id, reference, round.evidenceStore.get(reference));
    }
    const opinion = pipeline.opinion;
    const privateSource: StoredProvenance = { ingestion, deterministicRound: snapshotRound(round), ...(pipeline.contextualAnalysis ? { contextualAnalysis: pipeline.contextualAnalysis } : {}),
      ...(pipelineStageFailure ? { stageFailure: pipelineStageFailure } : {}), generatedAt: opinion.generatedAt };
    return { state: pipeline.state, opinion, inspectorSummaries: round?.results ?? [], ...(round ? { evidenceStore: round.evidenceStore } : {}), privateSource };
  }

  async resolveOpinion(record: OperatorRunRecord): Promise<{ opinion: Hom005Opinion; input: OpinionInput }> {
    if (!record.privateSource || !record.opinion) throw new Error('opinion_provenance_unavailable');
    const source = record.privateSource as StoredProvenance;
    if (!isHom005Opinion(record.opinion)) throw new Error('opinion_schema_invalid');
    let deterministicRound: LocalRound | undefined;
    if (source.deterministicRound) {
      const receipt = 'receipt' in source.ingestion ? source.ingestion.receipt : undefined;
      if (!receipt || source.ingestion.status !== 'ready') throw new Error('opinion_source_ingestion_incompatible');
      const original = await readQuarantine(this.store.paths.quarantine, receipt);
      const validatedFiles = await readZip(original);
      const evidence = await import('../deterministic/evidence-store.js').then(({ EvidenceStore }) => new EvidenceStore());
      const references = new Map([...record.evidence, ...source.deterministicRound.results.flatMap(result => result.evidence)].map(reference => [reference.sha256, reference]));
      for (const reference of references.values()) {
        const bytes = await this.store.getEvidence(record.id, reference.sha256);
        if (bytes.length !== reference.bytes) throw new Error('opinion_evidence_size_mismatch');
        evidence.put(bytes, reference.mediaType);
      }
      deterministicRound = { ...source.deterministicRound, evidenceStore: evidence, validatedFiles,
        async runAdditionalInspector() { throw new Error('additional_analysis_not_available_for_persisted_result'); } } as LocalRound;
    }
    const opinionInput: OpinionInput = { inspectionId: record.id, ingestion: source.ingestion,
      ...(deterministicRound ? { deterministicRound } : {}), ...(source.contextualAnalysis ? { contextualAnalysis: source.contextualAnalysis as never } : {}),
      ...(source.stageFailure ? { stageFailure: source.stageFailure } : {}), generatedAt: source.generatedAt };
    if (!verifyHom005Provenance(record.opinion, opinionInput)) throw new Error('hom005_persisted_provenance_mismatch');
    return { opinion: record.opinion, input: opinionInput };
  }

  async verifyPackage(bytes: Buffer, originalObject?: Uint8Array): Promise<OpinionVerification> {
    const settings = await this.store.getSettings();
    if (settings.caBaseUrl) {
      const ca = new CovilCa(new URL(settings.caBaseUrl));
      const { createCaOpinionKeyResolver } = await import('../hom006.js');
      const { verifyOpinionPackage } = await import('../hom006.js');
      return verifyOpinionPackage(bytes, { resolveKey: createCaOpinionKeyResolver(ca), ...(originalObject ? { originalObject } : {}) });
    }
    const { verifyOpinionPackage } = await import('../hom006.js');
    let key;
    try { key = settings.offlineTrustedPublicKeyPem ? createPublicKey(settings.offlineTrustedPublicKeyPem) : undefined; } catch { key = undefined; }
    let keyId = '';
    if (key?.asymmetricKeyType === 'ed25519') keyId = `ed25519-sha256:${createHash('sha256').update(key.export({ type: 'spki', format: 'der' }).subarray(-32)).digest('hex')}`;
    const resolver = async (requested: string): Promise<OpinionKeyLookup> => key && requested === keyId
      ? { status: 'found', publicKey: key, subjectId: settings.offlineTrustedSubjectId || null, keyState: 'not_checked', source: 'offline_trust_store' }
      : { status: 'unknown' };
    return verifyOpinionPackage(bytes, { resolveKey: resolver, ...(originalObject ? { originalObject } : {}) });
  }
}

async function runDiagnosticScript(root: string, scannerConfig: NodeJS.ProcessEnv, home: string): Promise<{ status: 'completed' | 'failed'; code: number | null; output: string }> {
  return new Promise(resolveResult => {
    const child = spawn('bash', [join(root, 'scripts/check-dependencies.sh')], { cwd: root, shell: false, stdio: ['ignore', 'pipe', 'pipe'], env: { PATH: process.env.PATH ?? '/usr/bin:/bin', HOME: home, ...scannerConfig, LANG: 'C.UTF-8', LC_ALL: 'C.UTF-8' } });
    const chunks: Buffer[] = []; let size = 0;
    const collect = (chunk: Buffer) => { if (size >= 64 * 1024) return; const part = chunk.subarray(0, 64 * 1024 - size); chunks.push(part); size += part.length; };
    child.stdout.on('data', collect); child.stderr.on('data', collect);
    const timer = setTimeout(() => child.kill('SIGKILL'), 60_000); timer.unref();
    child.once('error', () => { clearTimeout(timer); resolveResult({ status: 'failed', code: null, output: 'dependency_diagnostic_start_failed' }); });
    child.once('close', code => { clearTimeout(timer); const output = Buffer.concat(chunks).toString('utf8').replace(/(?:\/home\/[^\s/:]+|\/Users\/[^\s/:]+|[A-Za-z]:\\Users\\[^\\\s]+)/g, '[local-path]'); resolveResult({ status: code === 0 ? 'completed' : 'failed', code, output: output.slice(0, 64 * 1024) }); });
  });
}

const DIAGNOSTIC_LABELS: Record<string, string> = {
  clamav: 'ClamAV', yara: 'YARA', 'osv-scanner': 'OSV-Scanner', gitleaks: 'Gitleaks',
  retirejs: 'Retire.js', semgrep: 'Semgrep CE',
};

export function inspectorDiagnostic(output: string, id: string) {
  if (id === 'covil-ast' || id === 'text') return {
    id, availability: 'bundled', version: null, configuration: 'not_applicable',
    operational: 'not_tested_by_diagnosis', limitations: ['A execução só é comprovada durante uma inspeção.'], checks: [],
  };
  const label = DIAGNOSTIC_LABELS[id];
  if (!label) return { id, availability: 'not_reported', version: null, configuration: 'not_reported', operational: 'not_tested_by_diagnosis', limitations: ['Identificador não reconhecido pelo diagnóstico.'], checks: [] };
  const labels = new Set([label, id, ...(id === 'semgrep' ? ['Semgrep'] : [])]);
  const checks = output.split('\n').filter(line => labels.has(line.split(':', 1)[0]!)).map(line => line.slice(0, 512));
  const probe = checks.find(line => /instalado (?:no lockfile )?e executável|ausente;|consulta de versão falhou|versão incompatível ou consulta falhou/.test(line));
  const version = probe?.match(/instalado (?:no lockfile )?e executável \(([^()]{1,120})\)/)?.[1] ?? null;
  const availability = !probe ? 'not_reported'
    : probe.includes('ausente;') ? 'unavailable'
      : probe.includes('consulta de versão falhou') ? 'version_probe_failed'
        : checks.some(line => /versão (?:não suportada|incompatível)|versão incompatível/.test(line)) ? 'incompatible'
          : 'available';
  const configurationLines = checks.filter(line => !/instalado (?:no lockfile )?e executável|ausente;|consulta de versão falhou|versão incompatível ou consulta falhou/.test(line));
  const hasVerifiedProvenance = configurationLines.some(line => /proveniência (?:e tamanhos conferem|.*validada)/.test(line));
  const hasReadableConfiguration = configurationLines.some(line => /snapshot local encontrado|arquivo de regras legível|base offline configurado e legível|diretório de base configurado e legível|base local configurada e legível|regras locais legíveis|arquivo local de regras legível/.test(line));
  const hasUnavailableConfiguration = configurationLines.some(line => /ausente|inacessível|inconsistente|não configurad|incompatível|falha|ainda não preparada/.test(line));
  const configuration = hasUnavailableConfiguration ? 'incomplete_or_unavailable'
    : hasVerifiedProvenance ? 'provenance_verified'
      : hasReadableConfiguration ? 'readable_not_fully_verified'
        : 'not_reported';
  const limitations = checks.filter(line => /não testado|inconsistente|ausente|inacessível|não configurado|incompatível|falha|ainda não preparada/.test(line));
  return { id, availability, version, configuration, operational: 'not_tested_by_diagnosis', limitations, checks };
}
