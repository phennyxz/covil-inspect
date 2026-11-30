#!/usr/bin/env node

if (process.argv.length !== 3 || process.argv[2] !== '--diagnostic') {
  process.stderr.write('Uso: npm run build && node scripts/diagnose-semgrep-runtime.mjs --diagnostic\n');
  process.exit(2);
}

process.env.COVIL_INSPECT_SEMGREP_PROBE_DIAGNOSTIC = '1';
const { probeVersion } = await import('../dist/src/deterministic/version-probe.js');
const packageProbe = await probeVersion('semgrep');
const cliProbe = await probeVersion('semgrep', undefined, undefined, { semgrepCliDiagnostic: true });
const summarize = (result) => result.status === 'completed'
  ? { status: 'completed', version: result.output.toString('utf8').trim() }
  : { status: 'failed', reason: result.reason, ...(result.exitCode === undefined ? {} : { exitCode: result.exitCode }), diagnostic: result.diagnosticMessage ?? 'no_causal_runtime_diagnostic' };
process.stdout.write(`${JSON.stringify({ inspector: 'semgrep', packageVersionProbe: summarize(packageProbe), sandboxedCliStartup: summarize(cliProbe) })}\n`);
