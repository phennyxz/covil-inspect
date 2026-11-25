import { spawn } from 'node:child_process';
import { isAbsolute } from 'node:path';

export type ScanRequest = { kind: 'clamav'; inputDirectory: string } | { kind: 'yara'; inputDirectory: string; rulesDirectory: string };
export interface ScanOutput { code: number | null; stdout: Buffer; stderr: Buffer; failure?: string }

/** Fixed executable, flags and mounts; never interprets package content as arguments or shell. */
export async function runScan(request: ScanRequest, signal?: AbortSignal): Promise<ScanOutput> {
  if (process.platform !== 'linux') return { code: null, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0), failure: 'unsupported_platform' };
  if ((request.kind !== 'clamav' && request.kind !== 'yara') || !isAbsolute(request.inputDirectory) || (request.kind === 'yara' && !isAbsolute(request.rulesDirectory))) return { code: null, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0), failure: 'invalid_request' };
  if (signal?.aborted) return { code: null, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0), failure: 'cancelled' };
  const args = ['--as=2147483648', '--cpu=120', '--nproc=4096', '--', '/usr/bin/bwrap', '--unshare-all', '--die-with-parent', '--new-session',
    '--ro-bind', '/usr', '/usr', '--symlink', 'usr/lib', '/lib', '--symlink', 'usr/lib64', '/lib64', '--ro-bind', request.inputDirectory, '/input'];
  if (request.kind === 'clamav') args.push('--ro-bind', '/var/lib/clamav', '/db', '--dir', '/etc', '--dir', '/etc/clamav', '--ro-bind', '/etc/clamav/certs', '/etc/clamav/certs');
  else args.push('--ro-bind', request.rulesDirectory, '/rules');
  args.push('--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp', '--chdir', '/tmp', '--setenv', 'HOME', '/tmp', '--setenv', 'PATH', '/usr/bin', '--');
  if (request.kind === 'clamav') args.push('/usr/bin/clamscan', '--database=/db', '--recursive', '--no-summary', '/input');
  else args.push('/usr/bin/yara', '--recursive', '--no-follow-symlinks', '--disable-console-logs', '/rules/rules.yar', '/input');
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
