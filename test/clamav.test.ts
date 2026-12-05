import { strict as assert } from 'node:assert';
import { test } from 'node:test';
import { EvidenceStore } from '../src/deterministic/evidence-store.js';
import { buildCoverageAudit } from '../src/deterministic/coverage-audit.js';
import type { InspectorResult } from '../src/deterministic/contracts.js';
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

test('coverage audit never turns native OK or FOUND into policy PASS or DENY',()=>{
  const store=new EvidenceStore();
  const evidence=[store.put(Buffer.from('/input/a: OK\n/input/b: Test.Signature FOUND\n'),'text/plain'),store.put(Buffer.alloc(0),'text/plain')];
  const findings=parseClamOutput(store.get(evidence[0]!),1,new Set(['a','b'])).findings;
  const result:InspectorResult={inspector:'clamav',version:'ClamAV 1.5.4',status:'partial',inputSha256:'a'.repeat(64),configurationSha256:'b'.repeat(64),rulesSha256:'c'.repeat(64),observedAt:'2026-12-04T00:00:00.000Z',durationMs:1,exitCode:1,findings,coverage:{examined:2,skipped:0,basis:'tool-reported'},limitations:['engine_scan_limits_not_verified'],evidence};
  const audit=buildCoverageAudit(result,new Map([['a',Buffer.from('a')],['b',Buffer.from('b')]]),store);
  assert.equal(audit.coverage.nativeReportedFiles,2);
  assert.equal(audit.coverage.examined,null);
  assert.equal(audit.results.undetermined,2);
  assert.equal(audit.results.pass,null);
  assert.equal(audit.results.deny,null);
  assert.deepEqual(audit.files.map(f=>f.nativeState),['ok','match']);
});
