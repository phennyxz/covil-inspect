import { spawn } from 'node:child_process';
import type { InspectorId } from './contracts.js';

type ExternalInspector = Exclude<InspectorId, 'covil-ast' | 'text'>;
const executables: Readonly<Record<ExternalInspector, string>> = Object.freeze({
  clamav: '/usr/bin/clamscan', yara: '/usr/bin/yara', 'osv-scanner': '/usr/bin/osv-scanner',
  gitleaks: '/usr/bin/gitleaks', retirejs: '/usr/bin/retire', semgrep: '/usr/bin/semgrep',
});

export type ProbeResult = { status: 'completed'; output: Buffer } | { status: 'failed'; reason: 'unavailable' | 'timeout' | 'cancelled' | 'output_limit' | 'execution_failed' };

/** Only fixed --version probes are supported; this is not a scanner executor. */
export async function probeVersion(id: ExternalInspector, signal?: AbortSignal): Promise<ProbeResult> {
  if (process.platform !== 'linux' || !Object.hasOwn(executables, id)) return { status: 'failed', reason: 'unavailable' };
  if (signal?.aborted) return { status: 'failed', reason: 'cancelled' };
  const args = ['--as=536870912', '--cpu=10', '--nproc=4096', '--', '/usr/bin/bwrap', '--unshare-all', '--die-with-parent', '--new-session',
    '--ro-bind', '/usr', '/usr', '--symlink', 'usr/lib', '/lib', '--symlink', 'usr/lib64', '/lib64', '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp', '--chdir', '/tmp',
    '--setenv', 'HOME', '/tmp', '--setenv', 'PATH', '/usr/bin', '--', executables[id], '--version'];
  return new Promise(resolve => {
    const child = spawn('/usr/bin/prlimit', args, { shell: false, detached: true, stdio: ['ignore', 'pipe', 'pipe'], env: { PATH: '/usr/bin', LANG: 'C.UTF-8' } });
    let done = false, reason: 'timeout' | 'cancelled' | 'output_limit' | undefined, size = 0;
    const chunks: Buffer[] = [];
    const stop = (why: typeof reason) => {
      if (reason) return;
      reason = why;
      try { if (child.pid) process.kill(-child.pid, 'SIGKILL'); } catch { child.kill('SIGKILL'); }
    };
    const timer = setTimeout(() => stop('timeout'), 15_000);
    const abort = () => stop('cancelled');
    signal?.addEventListener('abort', abort, { once: true });
    const finish = (value: ProbeResult) => { if (done) return; done = true; clearTimeout(timer); signal?.removeEventListener('abort', abort); resolve(value); };
    const collect = (part: Buffer) => {
      size += part.length;
      if (size > 16_384) { stop('output_limit'); return; }
      chunks.push(part);
    };
    child.stdout.on('data', collect); child.stderr.on('data', collect);
    child.once('error', () => finish({ status: 'failed', reason: reason ?? 'unavailable' }));
    child.once('close', code => finish(reason ? { status: 'failed', reason } : code === 0 ? { status: 'completed', output: Buffer.concat(chunks) } : { status: 'failed', reason: 'execution_failed' }));
    if (signal?.aborted) abort();
  });
}
