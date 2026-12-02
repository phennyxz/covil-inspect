import { closeSync, existsSync, fsyncSync, mkdirSync, openSync, renameSync, unlinkSync, writeSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { dirname, resolve } from 'node:path';
import { providerFailureDiagnostic } from '../src/ai/provider-diagnostics.js';
import { performance } from 'node:perf_hooks';

export type IntegratedInspectorCheckpoint = {
  state: 'pending' | 'running' | 'completed' | 'partial' | 'failed' | 'skipped';
  version: string | null;
  durationMs: number | null;
  coverage: { examined: number; skipped: number; basis: string } | null;
  limitations: string[];
  findingCount: number | null;
  evidence: Array<{ sha256: string; bytes: number; private: boolean }>;
  configurationSha256: string | null;
  rulesSha256: string | null;
};

export interface IntegratedTestReport {
  schemaVersion: 'covil.hom004.integrated-test-report/1';
  runId: string;
  createdAt: string;
  updatedAt: string;
  checkpoint: number;
  sourceCommit: string;
  stage: string;
  execution: { interruption: string | null; exception: { type: string; code: string | null } | null };
  configuration: { project: string; location: string; model: string; api: 'v1'; requestTimeoutMs: number; maxWallMs: number; maxInputTokens: number; maxOutputTokens: number; maxTotalOutputTokens: number; maxContextBytes: number; maxCalls: 1; retries: 0; complementaryAnalyses: 0; estimatedCostCapUsd: number };
  package: { control: 'CTRL-009'; sha256: string | null; sizeBytes: number | null };
  hom002: { state: string; reason: string | null; steps: string[]; signatureVerified: boolean | null; testKey: boolean; quarantine: { checked: boolean; hashMatches: boolean | null; byteIdentical: boolean | null } };
  inspectors: Record<string, IntegratedInspectorCheckpoint>;
  evidence: { integrity: 'not_evaluated' | 'passed' | 'failed'; references: number; verified: number; private: boolean };
  privacy: { gitleaksState: string | null; gitleaksFindings: number | null; packageTextTransmissionAllowed: boolean | null; fragmentGate: 'not_reached' | 'passed' | 'blocked'; secretFragmentsObserved: 0 | 1 | null };
  provider: { providerVersion: string | null; modelVersion: string | null; calls: Array<{ operation: 'countTokens' | 'generate'; state: 'started' | 'completed' | 'failed'; startedAt: string; durationMs: number | null; requestSubmitted: boolean; serviceResponse: 'confirmed' | 'not_confirmed' | 'unknown'; httpStatus: number | null; diagnosticCode: string | null; diagnosticType: string | null; inputTokens: number | null; inputTokenSource: 'countTokens' | 'service_reported' | 'unknown'; outputTokens: number | null; candidateTokens: number | null; reasoningTokens: number | null; finishReason: string | null; jsonValid: boolean | null; institutionalSchemaValid: boolean | null }> };
  hom004: { state: string | null; failureCode: string | null; resultSchemaValid: boolean | null; referencesValid: boolean | null; ageRating: string | null; budget: unknown | null };
  acceptance: Array<{ criterion: string; state: 'satisfied' | 'not_satisfied' | 'not_evaluated'; reason: string | null }>;
}

export function newIntegratedTestReport(input: { sourceCommit: string; project: string; location: string; model: string; configuration?: Partial<IntegratedTestReport['configuration']>; now?: string }): IntegratedTestReport {
  const now = input.now ?? new Date().toISOString();
  const inspectors = ['clamav', 'yara', 'osv-scanner', 'gitleaks', 'retirejs', 'semgrep', 'covil-ast', 'text'];
  return {
    schemaVersion: 'covil.hom004.integrated-test-report/1', runId: randomUUID(), createdAt: now, updatedAt: now, checkpoint: 0,
    sourceCommit: input.sourceCommit, stage: 'initialized', execution: { interruption: null, exception: null },
    configuration: { project: input.project, location: input.location, model: input.model, api: 'v1', requestTimeoutMs: 180_000, maxWallMs: 600_000,
      maxInputTokens: 19_000, maxOutputTokens: 1_536, maxTotalOutputTokens: 1_536, maxContextBytes: 384 * 1024,
      maxCalls: 1, retries: 0, complementaryAnalyses: 0, estimatedCostCapUsd: 0.0501, ...input.configuration },
    package: { control: 'CTRL-009', sha256: null, sizeBytes: null },
    hom002: { state: 'pending', reason: null, steps: [], signatureVerified: null, testKey: true, quarantine: { checked: false, hashMatches: null, byteIdentical: null } },
    inspectors: Object.fromEntries(inspectors.map(id => [id, { state: 'pending', version: null, durationMs: null, coverage: null, limitations: [], findingCount: null, evidence: [], configurationSha256: null, rulesSha256: null }])),
    evidence: { integrity: 'not_evaluated', references: 0, verified: 0, private: true },
    privacy: { gitleaksState: null, gitleaksFindings: null, packageTextTransmissionAllowed: null, fragmentGate: 'not_reached', secretFragmentsObserved: null },
    provider: { providerVersion: null, modelVersion: null, calls: [] }, hom004: { state: null, failureCode: null, resultSchemaValid: null, referencesValid: null, ageRating: null, budget: null },
    acceptance: [],
  };
}

export function beginProviderCall(report: IntegratedTestReport, operation: 'countTokens' | 'generate', now = new Date().toISOString()) {
  const call: IntegratedTestReport['provider']['calls'][number] = { operation, state: 'started', startedAt: now, durationMs: null,
    requestSubmitted: false, serviceResponse: 'not_confirmed', httpStatus: null, diagnosticCode: null, diagnosticType: null,
    inputTokens: null, inputTokenSource: 'unknown', outputTokens: null, candidateTokens: null, reasoningTokens: null,
    finishReason: null, jsonValid: null, institutionalSchemaValid: null };
  report.provider.calls.push(call);
  return call;
}

export function providerRequestSubmitted(call: IntegratedTestReport['provider']['calls'][number]): void { call.requestSubmitted = true; }

export function providerCallFailed(call: IntegratedTestReport['provider']['calls'][number], error: unknown, durationMs: number): void {
  const diagnostic = providerFailureDiagnostic(error);
  call.state = 'failed';
  call.durationMs = Math.max(0, durationMs);
  call.serviceResponse = diagnostic.httpStatus !== undefined ? 'confirmed' : call.requestSubmitted ? 'unknown' : 'not_confirmed';
  call.httpStatus = diagnostic.httpStatus ?? null;
  call.diagnosticCode = (diagnostic.code ?? safeReportCode(error instanceof Error ? error.message : null))?.toLowerCase() ?? null;
  call.diagnosticType = diagnostic.type;
}

export function providerCallCompleted(call: IntegratedTestReport['provider']['calls'][number], durationMs: number): void {
  call.state = 'completed';
  call.durationMs = Math.max(0, durationMs);
  call.serviceResponse = 'confirmed';
}

export async function observeProviderOperation<T>(input: {
  report: IntegratedTestReport;
  operation: 'countTokens' | 'generate';
  persist: () => void;
  request: (markSubmitted: () => void) => Promise<T>;
  onSuccess?: (call: IntegratedTestReport['provider']['calls'][number], value: T) => void;
}): Promise<T> {
  const call = beginProviderCall(input.report, input.operation);
  input.persist();
  const started = performance.now();
  try {
    const value = await input.request(() => { providerRequestSubmitted(call); input.persist(); });
    providerCallCompleted(call, performance.now() - started);
    input.onSuccess?.(call, value);
    input.persist();
    return value;
  } catch (error) {
    providerCallFailed(call, error, performance.now() - started);
    input.persist();
    throw error;
  }
}

/** Atomic, mode-0600 JSON checkpoint. The report contract intentionally has no prompt or content fields. */
export function persistIntegratedTestReport(filePath: string, report: IntegratedTestReport): void {
  const destination = resolve(filePath);
  mkdirSync(dirname(destination), { recursive: true, mode: 0o700 });
  report.checkpoint++;
  report.updatedAt = new Date().toISOString();
  const bytes = Buffer.from(`${JSON.stringify(report, null, 2)}\n`);
  if (bytes.length > 1_048_576) throw new Error('integrated_report_size_limit');
  const temporary = `${destination}.${process.pid}.${randomUUID()}.tmp`;
  let descriptor: number | undefined;
  try {
    descriptor = openSync(temporary, 'wx', 0o600);
    let written = 0;
    while (written < bytes.length) written += writeSync(descriptor, bytes, written, bytes.length - written);
    fsyncSync(descriptor);
    closeSync(descriptor);
    descriptor = undefined;
    renameSync(temporary, destination);
  } finally {
    if (descriptor !== undefined) closeSync(descriptor);
    if (existsSync(temporary)) unlinkSync(temporary);
  }
}

export function safeReportCode(value: unknown): string | null {
  if (typeof value !== 'string' || !/^[A-Za-z][A-Za-z0-9_.:-]{0,99}$/.test(value.trim())) return null;
  return value.trim().toLowerCase();
}

export function initialAcceptance(): IntegratedTestReport['acceptance'] {
  return [
    'hom002_ready_signature_and_quarantine', 'eight_inspectors_reported', 'no_inspector_operational_failure',
    'gitleaks_positive_and_privacy_gate_closed', 'private_evidence_hashes_verified', 'original_quarantine_preserved',
    'exactly_one_count_and_at_most_one_generation', 'hom004_result_schema_and_references_valid', 'age_rating_none_when_package_content_withheld',
    'shared_ai_budget_not_exceeded',
  ].map(criterion => ({ criterion, state: 'not_evaluated', reason: null }));
}
