import { createOperatorApplication } from './http.js';
import { OperatorRuntime } from './runtime.js';
import { OperatorStore } from './store.js';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

export async function runOperatorCli(args = process.argv.slice(2)): Promise<number> {
  const command = args[0] ?? 'desktop';
  let format = 'auto';
  if (command === 'ca-check' && args.length >= 3 && args.at(-2) === '--format') { format = args.at(-1)!; args = args.slice(0,-2); }
  if (!(command === 'ca-check' ? args.length === 2 || args.length === 3 : ['desktop','diagnose','vertex-check'].includes(command) && args.slice(1).every(arg => arg === '--no-open'))) {
    process.stderr.write('Uso: covil-inspect [desktop [--no-open] | diagnose | vertex-check | ca-check KEY [SUBJECT] [--format auto|pem|hex|base64url|fingerprint|key-id]]\n'); return 2;
  }
  const store = new OperatorStore(); await store.initialize();
  const runtime = new OperatorRuntime(store);
  if (command === 'vertex-check') {
    try {
      const result = await runtime.probeVertex(await store.getSettings());
      process.stdout.write(JSON.stringify(result,null,2) + '\n');
      return result.status === 'verified' ? 0 : 1;
    } finally { await store.close(); }
  }
  if (command === 'ca-check') {
    try {
      const settings = await store.getSettings();
      const result = await runtime.probeCa(settings.caBaseUrl, args[1]!, args[2] ?? settings.issuerId, format);
      process.stdout.write(JSON.stringify(result,null,2) + '\n');
      return result.status === 'verified' ? 0 : 1;
    } finally { await store.close(); }
  }
  if (command === 'diagnose') {
    try { const result = await runtime.diagnose(); process.stdout.write(`${JSON.stringify(result, null, 2)}\n`); return 0; }
    finally { await store.close(); }
  }
  const app = await createOperatorApplication({ store, runtime, openBrowser: !args.includes('--no-open') });
  process.stdout.write(`COVIL Inspect local: ${app.url}\n`);
  const close = () => { void app.close().finally(() => { process.exitCode = 0; }); };
  process.once('SIGINT', close); process.once('SIGTERM', close);
  await new Promise<void>(resolve => app.server.once('close', resolve));
  return 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  runOperatorCli().then(code => { process.exitCode = code; }).catch(error => {
    const message = error instanceof Error && /^[a-z][a-z0-9_]{2,100}$/.test(error.message) ? error.message : 'operator_start_failed';
    process.stderr.write(`${message}\n`); process.exitCode = 1;
  });
}
