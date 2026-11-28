import { spawn } from 'node:child_process';
import { join } from 'node:path';
import type { InspectionBudget } from './budget.js';
import { nodeRuntime } from './node-runtime.js';
import { isNamespaceSetupFailure } from './sandbox-failure.js';
import { processResourceLimits } from './resource-limits.js';
import type { InspectorId } from './contracts.js';

type ExternalInspector = Exclude<InspectorId, 'covil-ast' | 'text'>;
const executables: Readonly<Record<ExternalInspector, string>> = Object.freeze({
  clamav: '/usr/bin/clamscan', yara: '/usr/bin/yara', 'osv-scanner': '/usr/bin/osv-scanner',
  gitleaks: '/usr/bin/gitleaks', retirejs: '/usr/bin/retire', semgrep: '/usr/bin/semgrep',
});

export type ProbeResult = { status: 'completed'; output: Buffer } | { status: 'failed'; reason: 'unavailable' | 'timeout' | 'cancelled' | 'output_limit' | 'execution_failed' | 'sandbox_unavailable' | 'invalid_resource_config'; exitCode?: number };

/** Only fixed --version probes are supported; this is not a scanner executor. */
export async function probeVersion(id: ExternalInspector, signal?: AbortSignal, budget?: InspectionBudget): Promise<ProbeResult> {
  if (process.platform !== 'linux' || !Object.hasOwn(executables, id)) return { status: 'failed', reason: 'unavailable' };
  const resourceResult = processResourceLimits(id, 'probe');
  if (!resourceResult.valid) return { status: 'failed', reason: 'invalid_resource_config' };
  const limits = resourceResult.limits;
  const activeSignal = budget ? AbortSignal.any([...(signal ? [signal] : []), budget.deadlineSignal]) : signal;
  try { budget?.claimProcess(activeSignal); } catch { return { status: 'failed', reason: 'cancelled' }; }
  if (activeSignal?.aborted) return { status: 'failed', reason: 'cancelled' };
  const args = [`--as=${limits.addressSpaceBytes}`, `--cpu=${limits.cpuSeconds}`, `--nproc=${limits.nproc}`, '--', '/usr/bin/bwrap', '--unshare-all', '--die-with-parent', '--new-session',
    '--ro-bind', '/usr', '/usr', '--symlink', 'usr/lib', '/lib', '--symlink', 'usr/lib64', '/lib64', '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp', '--chdir', '/tmp',
    '--setenv', 'HOME', '/tmp', '--setenv', 'PATH', '/usr/bin'];
  if (id === 'retirejs') {
    const modules = join(process.cwd(), 'node_modules');
    args.push('--dir', '/opt', '--dir', '/opt/covil-node-modules');
    for (const name of ['retire', 'astronomical', 'commander', 'walkdir', 'zod']) args.push('--ro-bind', join(modules, name), `/opt/covil-node-modules/${name}`);
    const runtime = nodeRuntime();
    if (runtime.mountSource && runtime.mountTarget) args.push('--dir', '/opt/covil-node-runtime', '--dir', '/opt/covil-node-runtime/bin', '--ro-bind', runtime.mountSource, runtime.mountTarget);
    args.push('--', runtime.executable, '/opt/covil-node-modules/retire/lib/cli.js', '--version');
  } else args.push('--', executables[id], '--version');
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
    activeSignal?.addEventListener('abort', abort, { once: true });
    const finish = (value: ProbeResult) => { if (done) return; done = true; clearTimeout(timer); activeSignal?.removeEventListener('abort', abort); resolve(value); };
    const collect = (part: Buffer) => {
      size += part.length;
      if (size > 16_384) { stop('output_limit'); return; }
      chunks.push(part);
    };
    child.stdout.on('data', collect); child.stderr.on('data', collect);
    child.once('error', () => finish({ status: 'failed', reason: reason ?? 'unavailable' }));
    child.once('close', code => {
      const output = Buffer.concat(chunks);
      finish(reason ? { status: 'failed', reason, ...(code === null ? {} : { exitCode: code }) }
        : code === 0 ? { status: 'completed', output }
          : { status: 'failed', reason: isNamespaceSetupFailure(output) ? 'sandbox_unavailable' : 'execution_failed', ...(code === null ? {} : { exitCode: code }) });
    });
    if (activeSignal?.aborted) abort();
  });
}
