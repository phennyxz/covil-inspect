import { strict as assert } from 'node:assert';
import { test } from 'node:test';
import { parseYaraOutput, inspectYara } from '../src/deterministic/yara.js';
import { EvidenceStore } from '../src/deterministic/evidence-store.js';
import { runScan } from '../src/deterministic/executor.js';

test('YARA findings preserve names containing spaces and colons', () => {
  const result = parseYaraOutput(Buffer.from('fixture /input/dir/a: b.js\n'), new Set(['dir/a: b.js']));
  assert.equal(result.valid, true);
  assert.deepEqual(result.findings.map(finding => [finding.value, finding.location.path]), [['fixture', 'dir/a: b.js']]);
  assert.equal(parseYaraOutput(Buffer.from('fixture /input/other\n'), new Set(['a'])).valid, false);
  assert.throws(() => parseYaraOutput(Buffer.from([255]), new Set()));
});

test('absent rule configuration fails and cancelled execution cannot succeed', async () => {
  const result = await inspectYara('/ignored', new Set(['a']), 'a'.repeat(64), new EvidenceStore());
  assert.equal(result.status, 'failed');
  assert.deepEqual(result.limitations, ['yara_rules_or_license_not_configured']);
  const ambiguous = await inspectYara('/ignored', new Set(['a\nb']), 'a'.repeat(64), new EvidenceStore(), { path: '/rules.yar', license: 'MIT' });
  assert.deepEqual(ambiguous.limitations, ['unsupported_ambiguous_paths']);
  const abort = new AbortController(); abort.abort();
  assert.equal((await runScan({ kind: 'yara', inputDirectory: '/ignored', rulesDirectory: '/ignored' }, abort.signal)).failure, 'cancelled');
});
