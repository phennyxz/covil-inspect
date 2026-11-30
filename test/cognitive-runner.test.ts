import { strict as assert } from 'node:assert';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';
import { evaluateCognitiveScreen } from '../src/ai/cognitive-screen.js';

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

test('critical COG-001 cannot receive even a screening match from keyword repetition without linked concern evidence', () => {
  const expectations = JSON.parse(readFileSync(resolve(root, 'test/cognitive/expectations.json'), 'utf8')) as { cases: Array<{ id: string; mustMention: string[]; mustNotClaim: string[]; semanticChecks?: Array<{ kind: string; fileRefs: string[]; acceptedStates: string[] }> }> };
  const expected = expectations.cases.find(item => item.id === 'COG-001')!;
  const lexicalFalseNegative = { summary: 'localStorage is read and POST is sent, but there is no risk.', findings: [], behaviorAssessments: [], uncertainties: [], limitations: [], ageRating: { suggested: 'none' } };
  const result = evaluateCognitiveScreen(expected, lexicalFalseNegative, { files: new Set(['file-00001', 'file-00002']), evidence: new Set(), findings: new Set() });
  assert.deepEqual(result.missing, []);
  assert.equal(result.screeningState, 'screening_divergence');
  assert.deepEqual(result.missingSemanticChecks, ['linked_sensitive_egress']);
});
