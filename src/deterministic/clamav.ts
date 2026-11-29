import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { lstat, readdir } from 'node:fs/promises';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';
import type { InspectorResult, NormalizedFinding } from './contracts.js';
import { EvidenceStore } from './evidence-store.js';
import { probeVersion } from './version-probe.js';
import { runScan } from './executor.js';
import type { InspectionBudget } from './budget.js';

const DATABASE = '/var/lib/clamav';
const CERTIFICATES = '/etc/clamav/certs';
const EXPECTED_VERSION = 'ClamAV 1.5.4';
const CONFIG_HASH = createHash('sha256').update('clamav-1.5.4:recursive:all-files:offline:bwrap:v1').digest('hex');
const UNAVAILABLE_HASH = createHash('sha256').update('clamav-database-unavailable').digest('hex');

async function databaseHash(databaseDirectory: string, certificateDirectory: string, signal?: AbortSignal, budget?: InspectionBudget): Promise<string> {
  const digest = createHash('sha256');
  const started = performance.now();
  let total = 0;
  for (const dir of [databaseDirectory, certificateDirectory]) {
    const info = await lstat(dir);
    if (!info.isDirectory() || info.isSymbolicLink()) throw new Error('invalid database directory');
    // Hash every entry: ClamAV also consumes allowlists and other database formats.
    const names = (await readdir(dir)).sort();
    if (!names.length || names.length > 128) throw new Error('database missing');
    for (const name of names) {
      const file = join(dir, name), stat = await lstat(file);
      if (!stat.isFile() || stat.isSymbolicLink() || stat.size > 512 * 1024 * 1024 - total) throw new Error('invalid database file');
      budget?.chargeConfigBytes(stat.size, signal);
      total += stat.size;
      digest.update(`${dir}/${name}\0${stat.size}\0`);
      for await (const chunk of createReadStream(file)) {
        if (signal?.aborted || performance.now() - started > 120_000) throw new Error('database hash interrupted');
        digest.update(chunk as Buffer);
      }
    }
  }
  return digest.digest('hex');
}

export function parseClamOutput(stdout: Buffer, code: number, paths: ReadonlySet<string>): { findings: NormalizedFinding[]; examined: number; complete: boolean } {
  const lines = new TextDecoder('utf-8', { fatal: true }).decode(stdout).split('\n').filter(Boolean);
  const seen = new Set<string>(), findings: NormalizedFinding[] = [];
  for (const line of lines) {
    const match = /^\/input\/(.*): (OK|(.{1,256}) FOUND)$/.exec(line);
    if (!match || !paths.has(match[1]!) || seen.has(match[1]!)) return { findings, examined: seen.size, complete: false };
    seen.add(match[1]!);
    if (match[3]) {
      if (findings.length >= 1024) return { findings, examined: seen.size, complete: false };
      findings.push({ kind: 'malware-signature', value: match[3], location: { path: match[1]! } });
    }
  }
  return { findings, examined: seen.size, complete: seen.size === paths.size && (code === 0 ? findings.length === 0 : code === 1 && findings.length > 0) };
}

/** Operates only on a validated private materialization. Native output remains private. */
export async function inspectClamAv(directory: string, paths: ReadonlySet<string>, inputSha256: string, store: EvidenceStore, signal?: AbortSignal, budget?: InspectionBudget, dataDirectories: { databaseDirectory?: string; certificateDirectory?: string } = {}): Promise<InspectorResult> {
  const start = performance.now(), observedAt = new Date().toISOString();
  const databaseDirectory = dataDirectories.databaseDirectory ?? DATABASE;
  const certificateDirectory = dataDirectories.certificateDirectory ?? CERTIFICATES;
  let version = 'unavailable', rulesSha256 = UNAVAILABLE_HASH, exitCode: number | null | undefined;
  const result = (status: 'partial' | 'failed', limitations: string[], findings: NormalizedFinding[] = [], evidence: InspectorResult['evidence'] = [], examined = 0): InspectorResult => ({ inspector: 'clamav', version, status, inputSha256, configurationSha256: CONFIG_HASH, rulesSha256, observedAt, durationMs: performance.now() - start, ...(exitCode === undefined ? {} : { exitCode }), findings, coverage: { examined, skipped: Math.max(0, paths.size - examined), basis: 'tool-reported' }, limitations, evidence });
  if ([...paths].some(path => /[\r\n]/.test(path))) return result('failed', ['unsupported_ambiguous_paths']);
  try {
    const probe = await probeVersion('clamav', signal, budget);
    if (probe.status !== 'completed') { exitCode = probe.exitCode; return result('failed', [`version_probe_${probe.reason}`]); }
    const observedVersion = probe.output.toString('utf8').trim();
    version = /^ClamAV [0-9]+\.[0-9]+\.[0-9]+$/.test(observedVersion) ? observedVersion : 'unavailable';
    if (version !== EXPECTED_VERSION) return result('failed', ['unsupported_clamav_version']);
    rulesSha256 = await databaseHash(databaseDirectory, certificateDirectory, signal, budget);
    const output = await runScan({ kind: 'clamav', inputDirectory: directory, databaseDirectory, certificateDirectory }, signal, budget);
    exitCode = output.code;
    const evidence = [store.put(output.stdout, 'text/plain'), store.put(output.stderr, 'text/plain')];
    if (output.failure || (output.code !== 0 && output.code !== 1)) return result('failed', [output.diagnostic ?? output.failure ?? 'scan_failed'], [], evidence);
    if (await databaseHash(databaseDirectory, certificateDirectory, signal, budget) !== rulesSha256) return result('failed', ['database_changed'], [], evidence);
    let parsed: ReturnType<typeof parseClamOutput>;
    try { parsed = parseClamOutput(output.stdout, output.code, paths); }
    catch { return result('failed', ['invalid_clamav_output'], [], evidence); }
    if (!parsed.complete || output.stderr.length) return result('partial', ['coverage_or_output_incomplete'], parsed.findings, evidence, parsed.examined);
    // Dataset freshness is not yet verified; do not imply complete mandatory coverage.
    return result('partial', ['database_freshness_not_verified', 'engine_scan_limits_not_verified', 'newer_clamav_patch_available'], parsed.findings, evidence, parsed.examined);
  } catch { return result('failed', ['clamav_operational_failure']); }
}
