import { strict as assert } from 'node:assert';
import { test } from 'node:test';
import { probeVersion } from '../src/deterministic/version-probe.js';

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

