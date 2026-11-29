import { strict as assert } from 'node:assert';
import { test } from 'node:test';
import { probeVersion, versionProbeArgv } from '../src/deterministic/version-probe.js';
import { processResourceLimits } from '../src/deterministic/resource-limits.js';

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
  assert.ok(gitleaks.includes('version'));
  assert.equal(gitleaks.includes('--version'), false);
  const semgrepLimits = processResourceLimits('semgrep', 'probe'); assert.equal(semgrepLimits.valid, true); if (!semgrepLimits.valid) return;
  const semgrep = versionProbeArgv('semgrep', semgrepLimits.limits);
  assert.ok(semgrep.includes('scan') && semgrep.includes('--disable-version-check'));
  assert.ok(semgrep.includes('SEMGREP_SEND_METRICS') && semgrep.includes('off'));
  const retireLimits = processResourceLimits('retirejs', 'probe'); assert.equal(retireLimits.valid, true); if (!retireLimits.valid) return;
  const retire = versionProbeArgv('retirejs', retireLimits.limits, '/trusted/project');
  assert.ok(retire.includes('/trusted/project/node_modules/meriyah'));
  assert.ok(retire.includes('/opt/covil-node-modules/node_modules/retire/lib/cli.js'));
  assert.ok(retire.includes('--unshare-all'));
});

