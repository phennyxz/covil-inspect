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
  schemaVersion: 'covil.hom004.integrated-test-report/5';
  runId: string;
  createdAt: string;
  updatedAt: string;
  checkpoint: number;
  sourceCommit: string;
  stage: string;
  execution: { interruption: string | null; exception: { type: string; code: string | null } | null };
  configuration: { project: string; location: string; model: string; api: 'v1'; requestTimeoutMs: number; maxWallMs: number; maxInputTokens: number; maxOutputTokens: number; maxTotalOutputTokens: number; maxContextBytes: number; maxCalls: 1; retries: 0; complementaryAnalyses: 0; estimatedCostCapUsd: number };
  package: { control: 'CTRL-009'; sha256: string | null; sizeBytes: number | null; validatedFileCount: number | null };
  hom002: { state: string; reason: string | null; steps: string[]; signatureVerified: boolean | null; testKey: boolean; quarantine: { checked: boolean; hashMatches: boolean | null; byteIdentical: boolean | null } };
  inspectors: Record<string, IntegratedInspectorCheckpoint>;
  evidence: { integrity: 'not_evaluated' | 'passed' | 'failed'; references: number; verified: number; private: boolean };
  privacy: { gitleaksState: string | null; gitleaksFindings: number | null; gitleaksExpectedSecretDetected: boolean | null; remoteProcessingAuthorized: boolean | null; processingMode: 'remote' | 'local' | 'none' | null; packageContentProcessingAllowed: boolean | null; packageContentTransmissionAllowed: boolean | null; includedFiles: number | null; redactedFiles: number | null; omittedFiles: number | null; includedBytes: number | null; omittedBytes: number | null; fragmentGate: 'not_reached' | 'passed' | 'blocked'; secretFragmentsObserved: 0 | 1 | null };
  provider: { providerVersion: string | null; modelVersion: string | null; calls: Array<{ operation: 'countTokens' | 'generate'; state: 'started' | 'completed' | 'failed'; startedAt: string; durationMs: number | null; requestSubmitted: boolean; serviceResponse: 'confirmed' | 'not_confirmed' | 'unknown'; httpStatus: number | null; diagnosticCode: string | null; diagnosticType: string | null; inputTokens: number | null; inputTokenSource: 'countTokens' | 'service_reported' | 'unknown'; outputTokens: number | null; candidateTokens: number | null; reasoningTokens: number | null; finishReason: string | null; jsonValid: boolean | null; institutionalSchemaValid: boolean | null }> };
  hom004: { state: string | null; failureCode: string | null; resultSchemaValid: boolean | null; referencesValid: boolean | null; ageRating: string | null; budget: unknown | null;
    investigationSummary: { totalElements: number; validatedElements: number; incongruentElements: number; unverifiedElements: number; investigativeOnlyElements: number; candidates: number; filesExamined: number; bytesExamined: number; limitsReached: boolean } | null;
    procedures: Array<{ id: string; instructionState: string; declaredCoverage: string; validationState: string; incongruences: string[] }>;
    validationDiagnostics: Array<{ rule: string; elementType: string; itemId: string; declaredState: string | null; fileRefCount: number; evidenceRefCount: number; deterministicFindingRefCount: number; lineDeclared: boolean; columnDeclared: boolean; candidateCount: number }> };
  acceptance: Array<{ criterion: string; state: 'satisfied' | 'not_satisfied' | 'not_evaluated'; reason: string | null }>;
}

export function newIntegratedTestReport(input: { sourceCommit: string; project: string; location: string; model: string; configuration?: Partial<IntegratedTestReport['configuration']>; now?: string }): IntegratedTestReport {
  const now = input.now ?? new Date().toISOString();
  const inspectors = ['clamav', 'yara', 'osv-scanner', 'gitleaks', 'retirejs', 'semgrep', 'covil-ast', 'text'];
  return {
    schemaVersion: 'covil.hom004.integrated-test-report/5', runId: randomUUID(), createdAt: now, updatedAt: now, checkpoint: 0,
    sourceCommit: input.sourceCommit, stage: 'initialized', execution: { interruption: null, exception: null },
    configuration: { project: input.project, location: input.location, model: input.model, api: 'v1', requestTimeoutMs: 180_000, maxWallMs: 600_000,
      maxInputTokens: 19_000, maxOutputTokens: 8_192, maxTotalOutputTokens: 8_192, maxContextBytes: 384 * 1024,
      maxCalls: 1, retries: 0, complementaryAnalyses: 0, estimatedCostCapUsd: 0.113, ...input.configuration },
    package: { control: 'CTRL-009', sha256: null, sizeBytes: null, validatedFileCount: null },
    hom002: { state: 'pending', reason: null, steps: [], signatureVerified: null, testKey: true, quarantine: { checked: false, hashMatches: null, byteIdentical: null } },
    inspectors: Object.fromEntries(inspectors.map(id => [id, { state: 'pending', version: null, durationMs: null, coverage: null, limitations: [], findingCount: null, evidence: [], configurationSha256: null, rulesSha256: null }])),
    evidence: { integrity: 'not_evaluated', references: 0, verified: 0, private: true },
    privacy: { gitleaksState: null, gitleaksFindings: null, gitleaksExpectedSecretDetected: null, remoteProcessingAuthorized: null, processingMode: null, packageContentProcessingAllowed: null, packageContentTransmissionAllowed: null, includedFiles: null, redactedFiles: null, omittedFiles: null, includedBytes: null, omittedBytes: null, fragmentGate: 'not_reached', secretFragmentsObserved: null },
    provider: { providerVersion: null, modelVersion: null, calls: [] }, hom004: { state: null, failureCode: null, resultSchemaValid: null, referencesValid: null, ageRating: null, budget: null, investigationSummary: null, procedures: [], validationDiagnostics: [] },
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
    'gitleaks_operational_execution', 'gitleaks_expected_secret_detected', 'gitleaks_full_file_coverage', 'authorized_vlg_content_sanitized_before_transmission',
    'private_evidence_hashes_verified', 'original_quarantine_preserved',
    'exactly_one_count_and_at_most_one_generation', 'hom004_result_schema_and_references_valid', 'no_unsupported_age_rating_for_credential_fixture',
    'shared_ai_budget_not_exceeded',
  ].map(criterion => ({ criterion, state: 'not_evaluated', reason: null }));
}

export function updateIntegratedAcceptance(report: IntegratedTestReport): void {
  const set = (criterion: string, state: 'satisfied' | 'not_satisfied' | 'not_evaluated', reason: string | null = null) => {
    const item = report.acceptance.find(entry => entry.criterion === criterion);
    if (item) { item.state = state; item.reason = reason; }
  };
  set('hom002_ready_signature_and_quarantine', report.hom002.state === 'ready' && report.hom002.signatureVerified === true ? 'satisfied' : report.hom002.state === 'pending' ? 'not_evaluated' : 'not_satisfied');
  const inspectorRows = Object.values(report.inspectors);
  const allReported = inspectorRows.every(item => ['completed', 'partial', 'failed', 'skipped'].includes(item.state));
  set('eight_inspectors_reported', allReported ? 'satisfied' : 'not_evaluated');
  set('no_inspector_operational_failure', allReported ? inspectorRows.every(item => item.state !== 'failed' && item.state !== 'skipped') ? 'satisfied' : 'not_satisfied' : 'not_evaluated');

  const gitleaks = report.inspectors.gitleaks!;
  const gitleaksSettled = ['completed', 'partial', 'failed', 'skipped'].includes(gitleaks.state);
  set('gitleaks_operational_execution', !gitleaksSettled ? 'not_evaluated' : gitleaks.state === 'completed' || gitleaks.state === 'partial' ? 'satisfied' : 'not_satisfied');
  set('gitleaks_expected_secret_detected', !gitleaksSettled || report.privacy.gitleaksExpectedSecretDetected === null ? 'not_evaluated'
    : ['completed', 'partial'].includes(gitleaks.state) && report.privacy.gitleaksExpectedSecretDetected ? 'satisfied' : 'not_satisfied');
  const expectedFiles = report.package.validatedFileCount;
  // Gitleaks 8.30.1 exposes aggregate bytes/findings but no trustworthy per-file scan manifest.
  // A matching aggregate count cannot prove which validated files were actually examined.
  set('gitleaks_full_file_coverage', !gitleaksSettled || expectedFiles === null ? 'not_evaluated' : 'not_satisfied',
    !gitleaksSettled || expectedFiles === null ? null : 'tool_does_not_report_examined_file_manifest');
  const privacyKnown = report.privacy.remoteProcessingAuthorized !== null && report.privacy.processingMode !== null && report.privacy.packageContentProcessingAllowed !== null && report.privacy.packageContentTransmissionAllowed !== null && report.privacy.includedFiles !== null && report.privacy.redactedFiles !== null && report.privacy.fragmentGate !== 'not_reached';
  const privacySafe = report.privacy.remoteProcessingAuthorized === true && report.privacy.processingMode === 'remote' && report.privacy.packageContentProcessingAllowed === true && report.privacy.packageContentTransmissionAllowed === true && (report.privacy.includedFiles ?? 0) > 0 && (report.privacy.redactedFiles ?? 0) > 0 && report.privacy.fragmentGate === 'passed' && report.privacy.secretFragmentsObserved === 0;
  set('authorized_vlg_content_sanitized_before_transmission', !privacyKnown ? 'not_evaluated' : privacySafe ? 'satisfied' : 'not_satisfied',
    !privacyKnown ? null : privacySafe ? null : 'remote_processing_authorization_mode_or_sanitization_gate_not_satisfied');

  set('private_evidence_hashes_verified', report.evidence.integrity === 'passed' && report.evidence.private ? 'satisfied' : report.evidence.integrity === 'failed' ? 'not_satisfied' : 'not_evaluated');
  set('original_quarantine_preserved', report.hom002.quarantine.byteIdentical === true && report.hom002.quarantine.hashMatches === true ? 'satisfied' : report.hom002.quarantine.checked ? 'not_satisfied' : 'not_evaluated');
  const calls = report.provider.calls;
  const count = calls.filter(call => call.operation === 'countTokens');
  const generation = calls.filter(call => call.operation === 'generate');
  set('exactly_one_count_and_at_most_one_generation', count.length > 1 || generation.length > 1 ? 'not_satisfied' : count.length === 1 && count[0]?.serviceResponse === 'confirmed' && !generation.some(call => call.state === 'started') ? 'satisfied' : 'not_evaluated');
  set('hom004_result_schema_and_references_valid', report.hom004.resultSchemaValid === false || report.hom004.referencesValid === false || report.hom004.state === 'failed' ? 'not_satisfied'
    : report.hom004.resultSchemaValid === true && report.hom004.referencesValid === true ? 'satisfied' : 'not_evaluated');
  set('no_unsupported_age_rating_for_credential_fixture', report.hom004.ageRating === 'none' ? 'satisfied' : report.hom004.ageRating === null ? 'not_evaluated' : 'not_satisfied');
  const budget = report.hom004.budget as Record<string, unknown> | null;
  const overBudget = budget && ((typeof budget.inputTokens === 'number' && budget.inputTokens > 19_000) || (typeof budget.outputTokens === 'number' && budget.outputTokens > 8_192) || budget.retryAttempts !== 0 || budget.complementaryAnalyses !== 0);
  const usageComplete = budget && budget.inputUsageState === 'complete' && budget.outputUsageState === 'complete';
  set('shared_ai_budget_not_exceeded', overBudget ? 'not_satisfied' : usageComplete ? 'satisfied' : 'not_evaluated');
}
