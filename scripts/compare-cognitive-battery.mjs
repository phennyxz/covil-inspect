import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const execute = promisify(execFile);
const models = (process.env.COVIL_OLLAMA_MODELS ?? '').split(',').map(item => item.trim()).filter(Boolean);
if (process.env.COVIL_OLLAMA_EXPERIMENTAL !== '1' || models.length < 2 || models.length > 8 || models.some(model => !/^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,127}$/.test(model)) || new Set(models).size !== models.length) {
  throw new Error('Set COVIL_OLLAMA_EXPERIMENTAL=1 and 2–8 exact, already installed tags in COVIL_OLLAMA_MODELS; the script never downloads models.');
}
const reports = [];
for (const model of models) {
  const env = { ...process.env, COVIL_OLLAMA_EXPERIMENTAL: '1', COVIL_OLLAMA_MODEL: model, COVIL_COGNITIVE_PROVIDER: 'ollama' };
  try {
    const result = await execute(process.execPath, ['scripts/run-cognitive-battery.mjs'], { env, timeout: Number(env.COVIL_OLLAMA_TIMEOUT_MS ?? 600000) * 20, maxBuffer: 12 * 1024 * 1024 });
    reports.push(JSON.parse(result.stdout));
  } catch (error) {
    const failure = error && typeof error === 'object' ? error : {};
    try { reports.push(JSON.parse(failure.stdout)); }
    catch { reports.push({ provider: 'ollama', model, summary: { operationalFailures: 1 }, failure: 'battery_process_failed' }); }
  }
}
const comparison = { schemaVersion: 'covil.hom004.cognitive-comparison/1.0', models: reports.map(report => ({ provider: report.provider, model: report.model,
  serverVersion: report.providerIdentity?.serverVersion ?? null, modelDigest: report.providerIdentity?.digest ?? null, configuration: report.configuration,
  summary: report.summary, resources: report.resources ?? null })), reports };
process.stdout.write(`${JSON.stringify(comparison, null, 2)}\n`);
if (reports.some(report => report.summary?.operationalFailures > 0)) process.exitCode = 2;
else if (reports.some(report => report.summary?.screeningDivergences > 0)) process.exitCode = 1;
