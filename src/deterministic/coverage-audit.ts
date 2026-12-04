import { createHash } from 'node:crypto';
import type { InspectorResult } from './contracts.js';
import { EvidenceStore } from './evidence-store.js';
import { parseClamOutput } from './clamav.js';

/** A scoped observation, not a package approval or a native process counter. */
export function buildCoverageAudit(result: InspectorResult, scope: ReadonlyMap<string, Buffer>, store: EvidenceStore) {
  let verified = false;
  if (result.inspector === 'clamav' && result.status === 'partial' &&
      (result.exitCode === 0 || result.exitCode === 1) &&
      result.limitations.includes('engine_scan_limits_not_verified') &&
      result.evidence.length === 2) {
    try {
      const parsed = parseClamOutput(store.get(result.evidence[0]!), result.exitCode, new Set(scope.keys()));
      verified = parsed.complete && store.get(result.evidence[1]!).length === 0 &&
        JSON.stringify(parsed.findings) === JSON.stringify(result.findings);
    } catch { verified = false; }
  }
  const files = [...scope].map(([path, bytes]) => ({
    path, sha256: createHash('sha256').update(bytes).digest('hex'),
    outcome: verified ? result.findings.some(f => f.location.path === path) ? 'deny' : 'pass' : 'undetermined',
  }));
  return {
    schemaVersion: 'covil.coverage-observation/0.1',
    inspector: result.inspector, inputSha256: result.inputSha256,
    configurationSha256: result.configurationSha256, rulesSha256: result.rulesSha256,
    observedAt: result.observedAt,
    activity: { rounds: 1, adapterInvocations: 1, completed: result.status === 'completed' || result.status === 'partial' ? 1 : 0, failed: result.status === 'failed' ? 1 : 0, skipped: result.status === 'skipped' ? 1 : 0, nativeInvocations: null },
    coverage: { scopeFiles: scope.size, eligible: verified ? scope.size : null, submitted: verified ? scope.size : null, examined: verified ? scope.size : null, skipped: verified ? 0 : null, basis: verified ? 'native-file-output' : 'unknown' },
    results: { pass: verified ? files.filter(f => f.outcome === 'pass').length : null, deny: verified ? files.filter(f => f.outcome === 'deny').length : null, warning: verified ? 0 : null, undetermined: verified ? 0 : scope.size, findings: result.findings.length },
    exitCode: result.exitCode ?? null,
    limitations: result.limitations,
    evidence: result.evidence,
    files,
  };
}

export function attachCoverageAudit(result: InspectorResult, scope: ReadonlyMap<string, Buffer>, store: EvidenceStore): InspectorResult {
  const audit = buildCoverageAudit(result, scope, store);
  try {
    const reference = store.put(Buffer.from(JSON.stringify(audit)), 'application/json');
    return { ...result, evidence: [...result.evidence, reference] };
  } catch {
    return { ...result, limitations: [...result.limitations, 'coverage_audit_evidence_unavailable'] };
  }
}
