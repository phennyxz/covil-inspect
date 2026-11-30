import { strict as assert } from 'node:assert';
import { test } from 'node:test';
import { probeVersion, versionProbeArgv } from '../src/deterministic/version-probe.js';
import { processResourceLimits } from '../src/deterministic/resource-limits.js';
import { usrMergeRuntimeMountArgs } from '../src/deterministic/runtime-mounts.js';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';

test('cancelled probes never start and unregistered tools are rejected', async () => {
  const controller = new AbortController(); controller.abort();
  assert.deepEqual(await probeVersion('clamav', controller.signal), { status: 'failed', reason: 'cancelled' });
  assert.deepEqual(await probeVersion('not-a-tool' as 'clamav'), { status: 'failed', reason: 'unavailable' });
});

test('cancellation after launch cannot be reported as successful', async () => {
  const controller = new AbortController();
  const pending = probeVersion('clamav', controller.signal);
  controller.abort();
  assert.deepEqual(await pending, { status: 'failed', reason: 'cancelled' });
});

test('tool probes use each pinned CLI form and mount only Retire.js runtime dependencies', () => {
  const gitleaksLimits = processResourceLimits('gitleaks', 'probe'); assert.equal(gitleaksLimits.valid, true); if (!gitleaksLimits.valid) return;
  const limits = gitleaksLimits.limits;
  const gitleaks = versionProbeArgv('gitleaks', limits);
  assert.equal(limits.addressSpaceBytes, 8_589_934_592);
  assert.ok(gitleaks.includes('version'));
  assert.equal(gitleaks.includes('--version'), false);
  const semgrepLimits = processResourceLimits('semgrep', 'probe'); assert.equal(semgrepLimits.valid, true); if (!semgrepLimits.valid) return;
  const semgrep = versionProbeArgv('semgrep', semgrepLimits.limits);
  assert.ok(semgrep.includes('/usr/lib/covil-inspect/semgrep-1.187.0/bin/python'));
  assert.ok(semgrep.includes('-c') && semgrep.some(item => item.includes('__VERSION__')));
  assert.equal(semgrep.includes('scan'), false);
  assert.ok(semgrep.includes('SEMGREP_SEND_METRICS') && semgrep.includes('off'));
  const diagnosticCli = versionProbeArgv('semgrep', semgrepLimits.limits, process.cwd(), true);
  assert.ok(diagnosticCli.includes('scan') && diagnosticCli.includes('--disable-version-check'));
  assert.ok(diagnosticCli.includes('--unshare-all'));
  const retireLimits = processResourceLimits('retirejs', 'probe'); assert.equal(retireLimits.valid, true); if (!retireLimits.valid) return;
  const retire = versionProbeArgv('retirejs', retireLimits.limits, '/trusted/project');
  assert.ok(retire.includes('/trusted/project/node_modules/meriyah'));
  assert.ok(retire.includes('/opt/covil-node-modules/node_modules/retire/lib/cli.js'));
  assert.ok(retire.includes('--unshare-all'));
  assert.ok(versionProbeArgv('semgrep', semgrepLimits.limits).join(' ').includes(usrMergeRuntimeMountArgs().join(' ')));
});

test('Gitleaks resource cap covers probe and scan without relaxing CPU or process limits', () => {
  for (const phase of ['probe', 'scan'] as const) {
    const resource = processResourceLimits('gitleaks', phase);
    assert.equal(resource.valid, true);
    if (!resource.valid) continue;
    assert.equal(resource.limits.addressSpaceBytes, 8 * 1024 * 1024 * 1024);
    assert.equal(resource.limits.cpuSeconds, phase === 'probe' ? 10 : 120);
    assert.equal(resource.limits.nproc, 2048);
  }
});

test('Semgrep runtime diagnostic requires explicit opt-in and does not dump environment', async () => {
  const script = await readFile(resolve('scripts/diagnose-semgrep-runtime.mjs'), 'utf8');
  assert.match(script, /process\.argv\[2\] !== '--diagnostic'/);
  assert.match(script, /COVIL_INSPECT_SEMGREP_PROBE_DIAGNOSTIC = '1'/);
  assert.match(script, /semgrepCliDiagnostic: true/);
  assert.doesNotMatch(script, /Object\.entries\(process\.env\)|process\.env\s*\)/);
});

