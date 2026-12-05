import { spawn } from 'node:child_process';
import { isAbsolute } from 'node:path';
import type { InspectionBudget } from './budget.js';
import { nodeRuntime, retireRuntimeMountArgs, RETIRE_CLI_PATH } from './node-runtime.js';
import { isNamespaceSetupFailure } from './sandbox-failure.js';
import { processResourceLimits } from './resource-limits.js';
import { classifyProcessFailure } from './failure-diagnostic.js';
import { usrMergeRuntimeMountArgs } from './runtime-mounts.js';
import { semgrepCaBundleAvailable, semgrepCaBundleMountArgs } from './semgrep-ca-bundle.js';

export type ScanRequest =
  | { kind: 'clamav'; inputDirectory: string; databaseDirectory: string; certificateDirectory: string }
  | { kind: 'yara'; inputDirectory: string; rulesDirectory: string }
  | { kind: 'osv-scanner'; inputDirectory: string; databaseDirectory: string }
  | { kind: 'gitleaks'; inputDirectory: string }
  | { kind: 'retirejs'; inputDirectory: string; databaseDirectory: string }
  | { kind: 'semgrep'; inputDirectory: string; rulesDirectory: string };
export interface ScanOutput { code: number | null; stdout: Buffer; stderr: Buffer; failure?: string; diagnostic?: string }

export function osvScanArgv(): string[] {
  return ['scan', 'source', '--data-source=native', '--offline', '--offline-vulnerabilities', '--all-packages', '--allow-no-lockfiles', '--format=json', '/input'];
}

export function retireScanArgv(): string[] {
  return ['--path', '/input', '--jsrepo', '/db/jsrepository.json', '--outputformat', 'json', '--exitwith', '0', '--nocache', '--verbose'];
}
export function semgrepScanArgv(): string[] {
  return ['scan', '--config=/rules/semgrep.yml', '--metrics=off', '--json', '--no-git-ignore', '--disable-version-check', '--jobs=1', '--verbose', '/input'];
}

export function gitleaksScanArgv(): string[] {
  return ['dir', '--redact=100', '--report-format=json', '--report-path=-', '--no-banner', '--no-color', '/input'];
}

/** Fixed executable, flags and mounts; never interprets package content as arguments or shell. */
export async function runScan(request: ScanRequest, signal?: AbortSignal, budget?: InspectionBudget): Promise<ScanOutput> {
  const activity=budget?.activity;
  const operationId=activity?.request('native_scan',request.kind);
  const outcome=await (async (): Promise<ScanOutput> => {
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
    '--ro-bind', '/usr', '/usr', ...usrMergeRuntimeMountArgs(), '--ro-bind', request.inputDirectory, '/input'];
  if (request.kind === 'clamav') args.push('--ro-bind', request.databaseDirectory, '/db', '--dir', '/etc', '--dir', '/etc/clamav', '--ro-bind', request.certificateDirectory, '/etc/clamav/certs');
  if (request.kind === 'yara' || request.kind === 'semgrep') args.push('--ro-bind', request.rulesDirectory, '/rules');
  if (request.kind === 'semgrep') {
    if (!await semgrepCaBundleAvailable()) return { code: null, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0), failure: 'ca_bundle_missing', diagnostic: 'ca_bundle_missing' };
    args.push(...semgrepCaBundleMountArgs());
  }
  if (request.kind === 'osv-scanner') args.push('--ro-bind', request.databaseDirectory, '/db');
  if (request.kind === 'retirejs') args.push('--dir', '/db', '--ro-bind', request.databaseDirectory, '/db/jsrepository.json');
  if (request.kind === 'retirejs') {
    args.push(...retireRuntimeMountArgs());
  }
  args.push('--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp');
  if (request.kind === 'semgrep') args.push('--dir', '/tmp/home', '--dir', '/tmp/home/.config');
  args.push('--chdir', '/tmp', '--setenv', 'HOME', request.kind === 'semgrep' ? '/tmp/home' : '/tmp', '--setenv', 'PATH', '/usr/bin', '--setenv', 'OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY', '/db', '--setenv', 'XDG_CONFIG_HOME', request.kind === 'semgrep' ? '/tmp/home/.config' : '/tmp', '--setenv', 'SEMGREP_SETTINGS_FILE', request.kind === 'semgrep' ? '/tmp/home/settings.yml' : '/tmp/settings.yml', '--setenv', 'SEMGREP_SEND_METRICS', 'off', '--');
  if (request.kind === 'clamav') args.push('/usr/bin/clamscan', '--database=/db', '--cvdcertsdir=/etc/clamav/certs', '--recursive', '--no-summary', '/input');
  else if (request.kind === 'yara') args.push('/usr/bin/yara', '--recursive', '--no-follow-symlinks', '--disable-console-logs', '/rules/rules.yar', '/input');
  else if (request.kind === 'osv-scanner') args.push('/usr/bin/osv-scanner', ...osvScanArgv());
  else if (request.kind === 'gitleaks') args.push('/usr/bin/gitleaks', ...gitleaksScanArgv());
  else if (request.kind === 'retirejs') args.push(nodeRuntime().executable, RETIRE_CLI_PATH, ...retireScanArgv());
  else args.push('/usr/bin/semgrep', ...semgrepScanArgv());
  return new Promise(resolve => {
    const child = spawn('/usr/bin/prlimit', args, { shell: false, detached: true, stdio: ['ignore', 'pipe', 'pipe'], env: { PATH: '/usr/bin', LANG: 'C.UTF-8' } });
    child.once('spawn',()=>{if(operationId)activity?.launcherStarted(operationId);});
    const stdout: Buffer[] = [], stderr: Buffer[] = [];
    let size = 0, failure: string | undefined, finished = false;
    const stop = (why: string) => { if (failure) return; failure = why; try { if (child.pid) process.kill(-child.pid, 'SIGKILL'); } catch { child.kill('SIGKILL'); } };
    const timer = setTimeout(() => stop('timeout'), 120_000);
    const abort = () => stop(budget?.deadlineSignal.aborted ? 'aggregate_timeout' : 'cancelled');
    activeSignal?.addEventListener('abort', abort, { once: true });
    const collect = (target: Buffer[]) => (bytes: Buffer) => { size += bytes.length; if (size > 1024 * 1024) stop('output_limit'); else target.push(bytes); };
    child.stdout.on('data', collect(stdout)); child.stderr.on('data', collect(stderr));
    const finish = (code: number | null, error?: string) => { if (finished) return; finished = true; clearTimeout(timer); activeSignal?.removeEventListener('abort', abort); const out = Buffer.concat(stdout), err = Buffer.concat(stderr); if (request.kind === 'gitleaks') { for (const chunk of stdout) chunk.fill(0); for (const chunk of stderr) chunk.fill(0); } const issue = failure ?? error ?? (code !== 0 && isNamespaceSetupFailure(err) ? 'sandbox_unavailable' : undefined); const diagnostic = code !== 0 || error ? (error ? 'process_launch_failed' : classifyProcessFailure(err, 'scan')) : undefined; resolve({ code, stdout: out, stderr: err, ...(issue === undefined ? {} : { failure: issue }), ...(diagnostic === undefined ? {} : { diagnostic }) }); };
    child.once('error', () => finish(null, 'unavailable')); child.once('close', code => finish(code));
    if (activeSignal?.aborted) abort();
  });
  })().catch((error:unknown)=>{if(operationId)activity?.finish(operationId,'failed',null,'executor_exception');throw error;});
  if(operationId&&activity){
    const record=activity.snapshot().find(item=>item.operationId===operationId)!;
    const launched=record.launcherStartedAt!==null;
    const success=outcome.failure===undefined&&(outcome.code===0||(outcome.code===1&&request.kind!=='yara'&&!/^(?:bwrap|prlimit):/m.test(outcome.stderr.toString('utf8'))));
    const reason=success?null:outcome.failure??outcome.diagnostic??null;
    const code=outcome.code;
    if(launched&&success)activity.start(operationId);
    activity.finish(operationId,success&&launched?'completed':!launched?'refused':reason==='cancelled'||reason==='timeout'||reason==='aggregate_timeout'||reason==='output_limit'?'interrupted':'failed',launched?code:null,reason);
  }
  return outcome;
}
