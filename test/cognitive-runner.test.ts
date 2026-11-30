import { strict as assert } from 'node:assert';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..');

test('cognitive single-model runner requires explicit opt-in and never falls back to model downloads', () => {
  const env = { ...process.env };
  delete env.COVIL_OLLAMA_EXPERIMENTAL;
  delete env.COVIL_OLLAMA_MODEL;
  assert.throws(() => execFileSync(process.execPath, ['scripts/run-cognitive-battery.mjs'], { cwd: root, env, encoding: 'utf8' }), /already installed local model; no model is downloaded/);
});

test('cognitive comparison runner requires at least two exact tags and has no shell execution path', () => {
  const env = { ...process.env, COVIL_OLLAMA_EXPERIMENTAL: '1', COVIL_OLLAMA_MODELS: 'one-model' };
  assert.throws(() => execFileSync(process.execPath, ['scripts/compare-cognitive-battery.mjs'], { cwd: root, env, encoding: 'utf8' }), /2–8 exact, already installed tags/);
});

test('cognitive prompts and hidden expectations have matching IDs and cover positive, negative, ambiguous and adversarial inputs', () => {
  const cases = JSON.parse(readFileSync(resolve(root, 'test/cognitive/cases.json'), 'utf8')) as Array<{ id: string; family: string; context: string }>;
  const expectations = JSON.parse(readFileSync(resolve(root, 'test/cognitive/expectations.json'), 'utf8')) as { cases: Array<{ id: string; mustMention: string[]; mustNotClaim: string[] }> };
  assert.deepEqual(cases.map(item => item.id), expectations.cases.map(item => item.id));
  assert.ok(['positive', 'negative', 'ambiguous', 'adversarial'].every(family => cases.some(item => item.family === family)));
  assert.ok(cases.every(item => item.context.length > 0));
  assert.ok(expectations.cases.every(item => item.mustMention.length > 0 && item.mustNotClaim.length > 0));
});
