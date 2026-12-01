import { strict as assert } from 'node:assert';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

test('Colab cognitive notebook has three execution cells and stays synthetic-only, loopback-bound and opt-in for model downloads', () => {
  const notebook = JSON.parse(readFileSync('notebooks/hom004-cognitive-colab.ipynb', 'utf8')) as { nbformat: number; cells: Array<{ cell_type: string; source: string[] }> };
  assert.equal(notebook.nbformat, 4);
  assert.equal(notebook.cells.filter(cell => cell.cell_type === 'code').length, 3);
  const source = notebook.cells.flatMap(cell => cell.source).join('\n');
  assert.ok(source.includes('test/cognitive/cases.json'));
  assert.ok(source.includes('scripts/run-cognitive-battery.mjs'));
  assert.ok(source.includes('OLLAMA_HOST'));
  assert.ok(source.includes('127.0.0.1:11434'));
  assert.ok(source.includes('ALLOW_MODEL_DOWNLOAD = False'));
  assert.ok(source.includes('[OLLAMA, "pull", MODEL]'));
  assert.ok(source.includes('providerIdentity') && source.includes('digest'));
  assert.ok(source.includes('commit') && source.includes('durationMs'));
  assert.ok(source.includes('files.download'));
  assert.ok(source.includes('GPU_MODE = "auto"'));
  assert.ok(source.includes('procedural-staged'));
  assert.ok(source.includes('OLLAMA_INSTALLER_SHA256'));
  assert.ok(source.includes('17659c2456c9e65a3b11056b76da51774911cb822f47bf44f7f3ecc0c40528a8'));
  assert.ok(source.includes('OLLAMA_VERSION_PIN'));
  assert.ok(source.includes('OLLAMA_VERSION.lstrip("v") != OLLAMA_VERSION_PIN.lstrip("v")'));
  assert.ok(source.includes('nvidia-smi não instalado/disponível'));
  assert.ok(source.includes('gpuDiagnostics'));
  assert.equal(source.includes('https://ollama.com/install.sh'), false, 'must not execute the mutable remote install script');
  for (const tag of ['qwen2.5-coder:1.5b', 'qwen3.5:4b', 'qwen2.5-coder:7b', 'qwen3:8b']) assert.ok(source.includes(tag));
  assert.ok(source.includes('COVIL_COGNITIVE_REPORT_PATH'));
  for (const forbidden of ['0.0.0.0', 'ngrok', 'cloudflared', 'localtunnel', 'GOOGLE_APPLICATION_CREDENTIALS', 'OLLAMA_API_KEY']) {
    assert.equal(source.toLowerCase().includes(forbidden.toLowerCase()), false, `notebook must not contain ${forbidden}`);
  }
});
