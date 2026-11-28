import { spawn } from 'node:child_process';
import { isAbsolute, join } from 'node:path';
import type { InspectionBudget } from './budget.js';
import { nodeRuntime } from './node-runtime.js';
import { isNamespaceSetupFailure } from './sandbox-failure.js';
import { processResourceLimits } from './resource-limits.js';

export type ScanRequest =
  | { kind: 'clamav'; inputDirectory: string; databaseDirectory: string; certificateDirectory: string }
  | { kind: 'yara'; inputDirectory: string; rulesDirectory: string }
  | { kind: 'osv-scanner'; inputDirectory: string; databaseDirectory: string }
  | { kind: 'gitleaks'; inputDirectory: string }
  | { kind: 'retirejs'; inputDirectory: string; databaseDirectory: string }
  | { kind: 'semgrep'; inputDirectory: string; rulesDirectory: string };
export interface ScanOutput { code: number | null; stdout: Buffer; stderr: Buffer; failure?: string }

/** Fixed executable, flags and mounts; never interprets package content as arguments or shell. */
export async function runScan(request: ScanRequest, signal?: AbortSignal, budget?: InspectionBudget): Promise<ScanOutput> {
  if (process.platform !== 'linux') return { code: null, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0), failure: 'unsupported_platform' };
  if (!isAbsolute(request.inputDirectory)) return { code: null, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0), failure: 'invalid_request' };
  if (('rulesDirectory' in request && !isAbsolute(request.rulesDirectory)) || ('databaseDirectory' in request && !isAbsolute(request.databaseDirectory))) return { code: null, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0), failure: 'invalid_request' };
  const activeSignal = budget ? AbortSignal.any([...(signal ? [signal] : []), budget.deadlineSignal]) : signal;
  try { budget?.claimProcess(activeSignal); } catch { return { code: null, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0), failure: 'aggregate_budget' }; }
  if (activeSignal?.aborted) return { code: null, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0), failure: 'cancelled' };
  const resourceResult = processResourceLimits(request.kind, 'scan');
  if (!resourceResult.valid) return { code: null, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0), failure: 'invalid_resource_config' };
  const limits = resourceResult.limits;
  const args = [`--as=${limits.addressSpaceBytes}`, `--cpu=${limits.cpuSeconds}`, `--nproc=${limits.nproc}`, '--', '/usr/bin/bwrap', '--unshare-all', '--die-with-parent', '--new-session',
    '--ro-bind', '/usr', '/usr', '--symlink', 'usr/lib', '/lib', '--symlink', 'usr/lib64', '/lib64', '--ro-bind', request.inputDirectory, '/input'];
  if (request.kind === 'clamav') args.push('--ro-bind', request.databaseDirectory, '/db', '--dir', '/etc', '--dir', '/etc/clamav', '--ro-bind', request.certificateDirectory, '/etc/clamav/certs');
  if (request.kind === 'yara' || request.kind === 'semgrep') args.push('--ro-bind', request.rulesDirectory, '/rules');
  if (request.kind === 'osv-scanner') args.push('--ro-bind', request.databaseDirectory, '/db');
  if (request.kind === 'retirejs') args.push('--dir', '/db', '--ro-bind', request.databaseDirectory, '/db/jsrepository.json');
  if (request.kind === 'retirejs') {
    const modules = join(process.cwd(), 'node_modules');
    args.push('--dir', '/opt', '--dir', '/opt/covil-node-modules');
    for (const name of ['retire', 'astronomical', 'commander', 'walkdir', 'zod']) args.push('--ro-bind', join(modules, name), `/opt/covil-node-modules/${name}`);
    const runtime = nodeRuntime();
    if (runtime.mountSource && runtime.mountTarget) args.push('--dir', '/opt/covil-node-runtime', '--dir', '/opt/covil-node-runtime/bin', '--ro-bind', runtime.mountSource, runtime.mountTarget);
  }
  args.push('--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp', '--chdir', '/tmp', '--setenv', 'HOME', '/tmp', '--setenv', 'PATH', '/usr/bin', '--setenv', 'OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY', '/db', '--setenv', 'SEMGREP_SEND_METRICS', 'off', '--');
  if (request.kind === 'clamav') args.push('/usr/bin/clamscan', '--database=/db', '--cvdcertsdir=/etc/clamav/certs', '--recursive', '--no-summary', '/input');
  else if (request.kind === 'yara') args.push('/usr/bin/yara', '--recursive', '--no-follow-symlinks', '--disable-console-logs', '/rules/rules.yar', '/input');
  else if (request.kind === 'osv-scanner') args.push('/usr/bin/osv-scanner', 'scan', 'source', '--offline', '--format=json', '/input');
  else if (request.kind === 'gitleaks') args.push('/usr/bin/gitleaks', 'dir', '--redact=100', '--report-format=json', '--report-path=/dev/stdout', '--no-banner', '--no-color', '/input');
  else if (request.kind === 'retirejs') args.push(nodeRuntime().executable, '/opt/covil-node-modules/retire/lib/cli.js', '--path', '/input', '--jsrepo', '/db/jsrepository.json', '--outputformat', 'json', '--exitwith', '0', '--nocache');
  else args.push('/usr/bin/semgrep', 'scan', '--config=/rules/semgrep.yml', '--metrics=off', '--json', '--no-git-ignore', '--disable-version-check', '/input');
  return new Promise(resolve => {
    const child = spawn('/usr/bin/prlimit', args, { shell: false, detached: true, stdio: ['ignore', 'pipe', 'pipe'], env: { PATH: '/usr/bin', LANG: 'C.UTF-8' } });
    const stdout: Buffer[] = [], stderr: Buffer[] = [];
    let size = 0, failure: string | undefined, finished = false;
    const stop = (why: string) => { if (failure) return; failure = why; try { if (child.pid) process.kill(-child.pid, 'SIGKILL'); } catch { child.kill('SIGKILL'); } };
    const timer = setTimeout(() => stop('timeout'), 120_000);
    const abort = () => stop(budget?.deadlineSignal.aborted ? 'aggregate_timeout' : 'cancelled');
    activeSignal?.addEventListener('abort', abort, { once: true });
    const collect = (target: Buffer[]) => (bytes: Buffer) => { size += bytes.length; if (size > 1024 * 1024) stop('output_limit'); else target.push(bytes); };
    child.stdout.on('data', collect(stdout)); child.stderr.on('data', collect(stderr));
    const finish = (code: number | null, error?: string) => { if (finished) return; finished = true; clearTimeout(timer); activeSignal?.removeEventListener('abort', abort); const out = Buffer.concat(stdout), err = Buffer.concat(stderr); if (request.kind === 'gitleaks') { for (const chunk of stdout) chunk.fill(0); for (const chunk of stderr) chunk.fill(0); } const issue = failure ?? error ?? (code !== 0 && isNamespaceSetupFailure(err) ? 'sandbox_unavailable' : undefined); resolve({ code, stdout: out, stderr: err, ...(issue === undefined ? {} : { failure: issue }) }); };
    child.once('error', () => finish(null, 'unavailable')); child.once('close', code => finish(code));
    if (activeSignal?.aborted) abort();
  });
}
