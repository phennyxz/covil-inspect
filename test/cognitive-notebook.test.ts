import { strict as assert } from 'node:assert';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

test('Colab cognitive notebook is synthetic-only, loopback-bound, opt-in for downloads and exports comparable reports', () => {
  const notebook = JSON.parse(readFileSync('notebooks/hom004-cognitive-colab.ipynb', 'utf8')) as { nbformat: number; cells: Array<{ cell_type: string; source: string[] }> };
  assert.equal(notebook.nbformat, 4);
  const source = notebook.cells.flatMap(cell => cell.source).join('\n');
  assert.ok(source.includes('test/cognitive/cases.json'));
  assert.ok(source.includes('scripts/run-cognitive-battery.mjs'));
  assert.ok(source.includes('OLLAMA_HOST'));
  assert.ok(source.includes('127.0.0.1:11434'));
  assert.ok(source.includes('ALLOW_MODEL_DOWNLOAD = False'));
  assert.ok(source.includes('ALLOW_MODEL_DOWNLOADS = False'));
  assert.ok(source.includes('[ollama_bin, "pull", MODEL_TAG]'));
  assert.ok(source.includes('providerIdentity') && source.includes('digest'));
  assert.ok(source.includes('colabHardware') && source.includes('durationMs'));
  assert.ok(source.includes('files.download'));
  assert.ok(source.includes('gpuUseClaim'));
  for (const forbidden of ['0.0.0.0', 'ngrok', 'cloudflared', 'localtunnel', 'GOOGLE_APPLICATION_CREDENTIALS', 'OLLAMA_API_KEY']) {
    assert.equal(source.toLowerCase().includes(forbidden.toLowerCase()), false, `notebook must not contain ${forbidden}`);
  }
});
