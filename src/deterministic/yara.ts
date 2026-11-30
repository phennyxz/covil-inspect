import { createHash } from 'node:crypto';
import { constants } from 'node:fs';
import { open } from 'node:fs/promises';
import { isAbsolute } from 'node:path';
import { performance } from 'node:perf_hooks';
import type { InspectorResult, NormalizedFinding } from './contracts.js';
import { EvidenceStore } from './evidence-store.js';
import { runScan } from './executor.js';
import { withMaterializedFiles } from './materialize.js';
import { probeVersion } from './version-probe.js';
import type { InspectionBudget } from './budget.js';

export interface YaraRules { path: string; license: string }
const UNAVAILABLE_HASH = createHash('sha256').update('yara-rules-unavailable').digest('hex');
// Operator-provided rules are trusted configuration, separate from the untrusted VLG limits.
export const MAX_TRUSTED_RULES_BYTES = 512 * 1024 * 1024;

export function parseYaraOutput(stdout: Buffer, paths: ReadonlySet<string>): { findings: NormalizedFinding[]; valid: boolean } {
  const lines = new TextDecoder('utf-8', { fatal: true }).decode(stdout).split('\n').filter(Boolean);
  const findings: NormalizedFinding[] = [];
  for (const line of lines) {
    const match = /^([A-Za-z_][A-Za-z0-9_]{0,127}) \/input\/(.*)$/.exec(line);
    if (!match || !paths.has(match[2]!) || findings.length >= 1024) return { findings, valid: false };
    findings.push({ kind: 'yara-rule-match', value: match[1]!, location: { path: match[2]! } });
  }
  return { findings, valid: true };
}

/** Rules are configured by the trusted operator, never selected by the submitter. */
export async function inspectYara(directory: string, paths: ReadonlySet<string>, inputSha256: string, store: EvidenceStore, rules?: YaraRules, signal?: AbortSignal, budget?: InspectionBudget): Promise<InspectorResult> {
  const started = performance.now(), observedAt = new Date().toISOString();
  let version = 'unavailable', rulesSha256 = UNAVAILABLE_HASH, exitCode: number | null | undefined;
  const configurationSha256 = createHash('sha256').update(JSON.stringify(['yara-4.5.0:recursive:no-follow:no-console:offline:bwrap:v1', rules?.license ?? 'unavailable'])).digest('hex');
  const result = (status: 'partial' | 'failed', limitations: string[], findings: NormalizedFinding[] = [], evidence: InspectorResult['evidence'] = []): InspectorResult => ({ inspector: 'yara', version, status, inputSha256, configurationSha256, rulesSha256, observedAt, durationMs: performance.now() - started, ...(exitCode === undefined ? {} : { exitCode }), findings, coverage: { examined: 0, skipped: 0, basis: 'unknown' }, limitations: [...limitations, 'per_file_coverage_not_reported'], evidence });
  if (!rules || !isAbsolute(rules.path) || !/^[A-Za-z0-9.+-]{1,128}$/.test(rules.license)) return result('failed', ['yara_rules_or_license_not_configured']);
  if ([...paths].some(path => /[\r\n]/.test(path))) return result('failed', ['unsupported_ambiguous_paths']);
  try {
    const probe = await probeVersion('yara', signal, budget);
    if (probe.status !== 'completed') { exitCode = probe.exitCode; return result('failed', [`version_probe_${probe.reason}`]); }
    const observed = probe.output.toString('utf8').trim();
    version = /^\d+\.\d+\.\d+$/.test(observed) ? observed : 'unavailable';
    if (version !== '4.5.0') return result('failed', ['unsupported_yara_version']);
    const handle = await open(rules.path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    let bytes: Buffer;
    try {
      const info = await handle.stat();
      if (!info.isFile() || info.size < 1 || info.size > MAX_TRUSTED_RULES_BYTES) return result('failed', ['invalid_yara_rules']);
      budget?.chargeConfigBytes(info.size, signal);
      bytes = Buffer.alloc(info.size);
      let offset = 0;
      while (offset < bytes.length) { const read = await handle.read(bytes, offset, bytes.length - offset, offset); if (!read.bytesRead) return result('failed', ['truncated_yara_rules']); offset += read.bytesRead; }
      const after = await handle.stat();
      if (after.size !== info.size || after.mtimeMs !== info.mtimeMs || after.ctimeMs !== info.ctimeMs) return result('failed', ['yara_rules_changed']);
    } finally { await handle.close(); }
    rulesSha256 = createHash('sha256').update(bytes).digest('hex');
    const output = await withMaterializedFiles(new Map([['rules.yar', bytes]]), ruleDirectory => runScan({ kind: 'yara', inputDirectory: directory, rulesDirectory: ruleDirectory }, signal, budget), budget, signal);
    exitCode = output.code;
    const evidence = [store.put(output.stdout, 'text/plain'), store.put(output.stderr, 'text/plain')];
    if (output.failure || output.code !== 0) return result('failed', [output.diagnostic ?? output.failure ?? 'yara_scan_failed'], [], evidence);
    let parsed: ReturnType<typeof parseYaraOutput>;
    try { parsed = parseYaraOutput(output.stdout, paths); }
    catch { return result('failed', ['invalid_yara_output'], [], evidence); }
    if (!parsed.valid || output.stderr.length) return result('partial', ['yara_output_incomplete'], parsed.findings, evidence);
    return result('partial', ['rules_license_operator_declared', 'yara_per_file_coverage_not_verified', 'newer_yara_release_unverified'], parsed.findings, evidence);
  } catch { return result('failed', ['yara_operational_failure']); }
}
