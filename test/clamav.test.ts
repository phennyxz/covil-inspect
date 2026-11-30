import { strict as assert } from 'node:assert';
import { test } from 'node:test';
import { parseClamOutput } from '../src/deterministic/clamav.js';

test('normalizes ClamAV clean and detected output without declaring a verdict', () => {
  const parsed = parseClamOutput(Buffer.from('/input/a: OK\n/input/b: Test.Signature FOUND\n'), 1, new Set(['a', 'b']));
  assert.equal(parsed.complete, true);
  assert.equal(parsed.examined, 2);
  assert.deepEqual(parsed.findings.map(item => [item.kind, item.value, item.location.path]), [['malware-signature', 'Test.Signature', 'b']]);
});

test('missing, duplicate, foreign and inconsistent output never indicates complete coverage', () => {
  for (const output of ['/input/a: OK\n', '/input/a: OK\n/input/a: OK\n', '/input/a: OK\n/input/other: OK\n']) {
    assert.equal(parseClamOutput(Buffer.from(output), 0, new Set(['a', 'b'])).complete, false);
  }
  assert.equal(parseClamOutput(Buffer.from('/input/a: Test FOUND\n'), 0, new Set(['a'])).complete, false);
  assert.throws(() => parseClamOutput(Buffer.from([255]), 0, new Set()));
});

test('ClamAV output accepts colon in a known path and rejects truncated output', () => {
  const paths = new Set(['a: b.js']);
  assert.equal(parseClamOutput(Buffer.from('/input/a: b.js: OK\n'), 0, paths).complete, true);
  assert.equal(parseClamOutput(Buffer.from('/input/a: b.js: O'), 0, paths).complete, false);
});
