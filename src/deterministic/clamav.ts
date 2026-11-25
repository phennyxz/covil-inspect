import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { lstat, readdir } from 'node:fs/promises';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';
import type { InspectorResult, NormalizedFinding } from './contracts.js';
import { EvidenceStore } from './evidence-store.js';
import { probeVersion } from './version-probe.js';

const DATABASE = '/var/lib/clamav';
const CERTIFICATES = '/etc/clamav/certs';
const EXPECTED_VERSION = 'ClamAV 1.5.4';
const CONFIG_HASH = createHash('sha256').update('clamav-1.5.4:recursive:all-files:offline:bwrap:v1').digest('hex');
const UNAVAILABLE_HASH = createHash('sha256').update('clamav-database-unavailable').digest('hex');

async function databaseHash(signal?: AbortSignal): Promise<string> {
  const digest = createHash('sha256');
  const started = performance.now();
  let total = 0;
  for (const dir of [DATABASE, CERTIFICATES]) {
    const info = await lstat(dir);
    if (!info.isDirectory() || info.isSymbolicLink()) throw new Error('invalid database directory');
    // Hash every entry: ClamAV also consumes allowlists and other database formats.
    const names = (await readdir(dir)).sort();
    if (!names.length || names.length > 128) throw new Error('database missing');
    for (const name of names) {
      const file = join(dir, name), stat = await lstat(file);
      if (!stat.isFile() || stat.isSymbolicLink() || stat.size > 512 * 1024 * 1024 - total) throw new Error('invalid database file');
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

interface ScanOutput { code: number | null; stdout: Buffer; stderr: Buffer; failure?: string }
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
async function scan(directory: string, signal?: AbortSignal): Promise<ScanOutput> {
  if (signal?.aborted) return { code: null, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0), failure: 'cancelled' };
  const args = ['--as=2147483648', '--cpu=120', '--nproc=4096', '--', '/usr/bin/bwrap', '--unshare-all', '--die-with-parent', '--new-session',
    '--ro-bind', '/usr', '/usr', '--symlink', 'usr/lib', '/lib', '--symlink', 'usr/lib64', '/lib64', '--ro-bind', directory, '/input', '--ro-bind', DATABASE, '/db', '--dir', '/etc', '--dir', '/etc/clamav', '--ro-bind', CERTIFICATES, '/etc/clamav/certs', '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp', '--chdir', '/tmp', '--setenv', 'HOME', '/tmp', '--setenv', 'PATH', '/usr/bin', '--', '/usr/bin/clamscan', '--database=/db', '--recursive', '--no-summary', '/input'];
  return new Promise(resolve => {
    const child = spawn('/usr/bin/prlimit', args, { shell: false, detached: true, stdio: ['ignore', 'pipe', 'pipe'], env: { PATH: '/usr/bin', LANG: 'C.UTF-8' } });
    const stdout: Buffer[] = [], stderr: Buffer[] = [];
    let size = 0, failure: string | undefined, finished = false;
    const stop = (why: string) => { if (failure) return; failure = why; try { if (child.pid) process.kill(-child.pid, 'SIGKILL'); } catch { child.kill('SIGKILL'); } };
    const timer = setTimeout(() => stop('timeout'), 120_000);
    const abort = () => stop('cancelled');
    signal?.addEventListener('abort', abort, { once: true });
    const collect = (target: Buffer[]) => (bytes: Buffer) => { size += bytes.length; if (size > 1024 * 1024) stop('output_limit'); else target.push(bytes); };
    child.stdout.on('data', collect(stdout)); child.stderr.on('data', collect(stderr));
    const finish = (code: number | null, error?: string) => { if (finished) return; finished = true; clearTimeout(timer); signal?.removeEventListener('abort', abort); const issue = failure ?? error; resolve({ code, stdout: Buffer.concat(stdout), stderr: Buffer.concat(stderr), ...(issue === undefined ? {} : { failure: issue }) }); };
    child.once('error', () => finish(null, 'unavailable')); child.once('close', code => finish(code));
    if (signal?.aborted) abort();
  });
}

/** Operates only on a validated private materialization. Native output remains private. */
export async function inspectClamAv(directory: string, paths: ReadonlySet<string>, inputSha256: string, store: EvidenceStore, signal?: AbortSignal): Promise<InspectorResult> {
  const start = performance.now(), observedAt = new Date().toISOString();
  let version = 'unavailable', rulesSha256 = UNAVAILABLE_HASH;
  const result = (status: 'partial' | 'failed', limitations: string[], findings: NormalizedFinding[] = [], evidence: InspectorResult['evidence'] = [], examined = 0): InspectorResult => ({ inspector: 'clamav', version, status, inputSha256, configurationSha256: CONFIG_HASH, rulesSha256, observedAt, durationMs: performance.now() - start, findings, coverage: { examined, skipped: Math.max(0, paths.size - examined) }, limitations, evidence });
  try {
    const probe = await probeVersion('clamav', signal);
    if (probe.status !== 'completed') return result('failed', [`version_probe_${probe.reason}`]);
    const observedVersion = probe.output.toString('utf8').trim();
    version = /^ClamAV [0-9]+\.[0-9]+\.[0-9]+$/.test(observedVersion) ? observedVersion : 'unavailable';
    if (version !== EXPECTED_VERSION) return result('failed', ['unsupported_clamav_version']);
    rulesSha256 = await databaseHash(signal);
    const output = await scan(directory, signal);
    const evidence = [store.put(output.stdout, 'text/plain'), store.put(output.stderr, 'text/plain')];
    if (output.failure || (output.code !== 0 && output.code !== 1)) return result('failed', [output.failure ?? 'scan_failed'], [], evidence);
    if (await databaseHash(signal) !== rulesSha256) return result('failed', ['database_changed'], [], evidence);
    const parsed = parseClamOutput(output.stdout, output.code, paths);
    if (!parsed.complete || output.stderr.length) return result('partial', ['coverage_or_output_incomplete'], parsed.findings, evidence, parsed.examined);
    // Dataset freshness is not yet verified; do not imply complete mandatory coverage.
    return result('partial', ['database_freshness_not_verified', 'engine_scan_limits_not_verified', 'overall_budget_not_enforced', 'newer_clamav_patch_available'], parsed.findings, evidence, parsed.examined);
  } catch { return result('failed', ['clamav_operational_failure']); }
}
