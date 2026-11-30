#!/usr/bin/env node

if (process.argv.length !== 3 || process.argv[2] !== '--diagnostic') {
  process.stderr.write('Uso: npm run build && node scripts/diagnose-semgrep-runtime.mjs --diagnostic\n');
  process.exit(2);
}

process.env.COVIL_INSPECT_SEMGREP_PROBE_DIAGNOSTIC = '1';
const { probeVersion } = await import('../dist/src/deterministic/version-probe.js');
const result = await probeVersion('semgrep');
if (result.status === 'completed') {
  const version = result.output.toString('utf8').trim();
  process.stdout.write(`${JSON.stringify({ inspector: 'semgrep', status: 'completed', version })}\n`);
} else {
  process.stdout.write(`${JSON.stringify({
    inspector: 'semgrep', status: 'failed', reason: result.reason,
    ...(result.exitCode === undefined ? {} : { exitCode: result.exitCode }),
    diagnostic: result.diagnosticMessage ?? 'no_native_diagnostic',
  })}\n`);
}
