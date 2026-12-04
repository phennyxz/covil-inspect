import { spawn } from 'node:child_process';
import type { InspectionBudget } from './budget.js';
import { nodeRuntime, retireRuntimeMountArgs, RETIRE_CLI_PATH } from './node-runtime.js';
import { isNamespaceSetupFailure } from './sandbox-failure.js';
import { processResourceLimits } from './resource-limits.js';
import { classifyProcessFailure, sanitizeSemgrepProbeDiagnostic } from './failure-diagnostic.js';
import type { FailureDiagnosticCode } from './failure-diagnostic.js';
import type { InspectorId } from './contracts.js';
import type { ProcessResourceLimits } from './resource-limits.js';
import { usrMergeRuntimeMountArgs } from './runtime-mounts.js';
import { semgrepCaBundleAvailable, semgrepCaBundleMountArgs } from './semgrep-ca-bundle.js';

type ExternalInspector = Exclude<InspectorId, 'covil-ast' | 'text'>;
const executables: Readonly<Record<ExternalInspector, string>> = Object.freeze({
  clamav: '/usr/bin/clamscan', yara: '/usr/bin/yara', 'osv-scanner': '/usr/bin/osv-scanner',
  gitleaks: '/usr/bin/gitleaks', retirejs: '/usr/bin/retire', semgrep: '/usr/bin/semgrep',
});
const SEMGREP_PYTHON = '/usr/lib/covil-inspect/semgrep-1.187.0/bin/python';
const SEMGREP_VERSION_SNIPPET = 'from semgrep import __VERSION__; print(__VERSION__)';

export type ProbeFailureReason = 'unavailable' | 'timeout' | 'cancelled' | 'output_limit' | 'execution_failed' | 'sandbox_unavailable' | 'invalid_resource_config' | 'ca_bundle_missing' | FailureDiagnosticCode;
export type ProbeResult = { status: 'completed'; output: Buffer } | { status: 'failed'; reason: ProbeFailureReason; exitCode?: number; diagnosticMessage?: string };

const SEMGREP_DIAGNOSTIC_ENV = 'COVIL_INSPECT_SEMGREP_PROBE_DIAGNOSTIC';

/** Fixed, inspectable sandbox argv; VLG paths never participate in version probes. */
export function versionProbeArgv(id: ExternalInspector, limits: ProcessResourceLimits, cwd = process.cwd(), semgrepCliDiagnostic = false): string[] {
  const args = [`--as=${limits.addressSpaceBytes}`, `--cpu=${limits.cpuSeconds}`, `--nproc=${limits.nproc}`, '--', '/usr/bin/bwrap', '--unshare-all', '--die-with-parent', '--new-session',
    '--ro-bind', '/usr', '/usr', ...usrMergeRuntimeMountArgs(), '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp', '--chdir', '/tmp',
    '--setenv', 'HOME', '/tmp', '--setenv', 'PATH', '/usr/bin'];
  if (id === 'semgrep') args.push('--dir', '/tmp/home', '--dir', '/tmp/home/.config', '--setenv', 'HOME', '/tmp/home', '--setenv', 'XDG_CONFIG_HOME', '/tmp/home/.config', '--setenv', 'SEMGREP_SETTINGS_FILE', '/tmp/home/settings.yml', '--setenv', 'SEMGREP_SEND_METRICS', 'off', '--setenv', 'PYTHONNOUSERSITE', '1', '--setenv', 'PYTHONDONTWRITEBYTECODE', '1');
  if (id === 'semgrep' && semgrepCliDiagnostic) args.push(...semgrepCaBundleMountArgs());
  if (id === 'retirejs') {
    args.push(...retireRuntimeMountArgs(cwd));
    const runtime = nodeRuntime();
    args.push('--', runtime.executable, RETIRE_CLI_PATH, '--version');
  } else if (id === 'gitleaks') args.push('--', executables[id], 'version');
  else if (id === 'semgrep' && semgrepCliDiagnostic) args.push('--', executables[id], 'scan', '--disable-version-check', '--version');
  else if (id === 'semgrep') args.push('--', SEMGREP_PYTHON, '-c', SEMGREP_VERSION_SNIPPET);
  else args.push('--', executables[id], '--version');
  return args;
}

/** Only fixed local version probes are supported; this is not a scanner executor. */
export async function probeVersion(id: ExternalInspector, signal?: AbortSignal, budget?: InspectionBudget, options: { semgrepCliDiagnostic?: boolean } = {}): Promise<ProbeResult> {
  const activity=budget?.activity;
  const operationId=activity?.request('probe',id);
  const outcome=await (async (): Promise<ProbeResult> => {
  if (process.platform !== 'linux' || !Object.hasOwn(executables, id)) return { status: 'failed', reason: 'unavailable' };
  const resourceResult = processResourceLimits(id, 'probe');
  if (!resourceResult.valid) return { status: 'failed', reason: 'invalid_resource_config' };
  const limits = resourceResult.limits;
  const activeSignal = budget ? AbortSignal.any([...(signal ? [signal] : []), budget.deadlineSignal]) : signal;
  try { budget?.claimProcess(activeSignal); } catch { return { status: 'failed', reason: 'cancelled' }; }
  if (activeSignal?.aborted) return { status: 'failed', reason: 'cancelled' };
  if (id === 'semgrep' && options.semgrepCliDiagnostic && !await semgrepCaBundleAvailable()) return { status: 'failed', reason: 'ca_bundle_missing' };
  const args = versionProbeArgv(id, limits, process.cwd(), options.semgrepCliDiagnostic === true);
  return new Promise(resolve => {
    const child = spawn('/usr/bin/prlimit', args, { shell: false, detached: true, stdio: ['ignore', 'pipe', 'pipe'], env: { PATH: '/usr/bin', LANG: 'C.UTF-8' } });
    child.once('spawn',()=>{if(operationId)activity?.launcherStarted(operationId);});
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
      const diagnosticMessage = id === 'semgrep' && process.env[SEMGREP_DIAGNOSTIC_ENV] === '1' ? sanitizeSemgrepProbeDiagnostic(output) : undefined;
      finish(reason ? { status: 'failed', reason, ...(code === null ? {} : { exitCode: code }), ...(diagnosticMessage ? { diagnosticMessage } : {}) }
        : code === 0 ? { status: 'completed', output }
          : { status: 'failed', reason: isNamespaceSetupFailure(output) ? 'sandbox_unavailable' : classifyProcessFailure(output, 'probe'), ...(code === null ? {} : { exitCode: code }), ...(diagnosticMessage ? { diagnosticMessage } : {}) });
    });
    if (activeSignal?.aborted) abort();
  });
  })().catch((error:unknown)=>{if(operationId)activity?.finish(operationId,'failed',null,'executor_exception');throw error;});
  if(operationId&&activity){
    const record=activity.snapshot().find(item=>item.operationId===operationId)!;
    const launched=record.launcherStartedAt!==null;
    const success=outcome.status==='completed';
    const reason=outcome.status==='failed'?outcome.reason:null;
    const code=outcome.status==='failed'?outcome.exitCode??null:0;
    if(launched&&success)activity.start(operationId);
    activity.finish(operationId,success&&launched?'completed':!launched?'refused':reason==='cancelled'||reason==='timeout'||reason==='aggregate_timeout'||reason==='output_limit'?'interrupted':'failed',launched?code:null,reason);
  }
  return outcome;
}
