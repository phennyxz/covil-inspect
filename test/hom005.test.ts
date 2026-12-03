import { strict as assert } from 'node:assert';
import { createHash, createPublicKey } from 'node:crypto';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { consolidateOpinion, isHom005Opinion, resolveOpinionVerdict } from '../src/hom005.js';
import { runHom004Pipeline } from '../src/ai/pipeline.js';
import { analyzeReadyObject, type LocalRound } from '../src/deterministic/local-round.js';
import type { InspectorId, InspectorResult, EvidenceReference } from '../src/deterministic/contracts.js';
import { ingest, type IngestionResult } from '../src/ingest.js';
import { inspectWithGemini } from '../src/ai/inspector.js';
import { buildAiContext } from '../src/ai/context.js';
import { DEFAULT_GEMINI_MODEL, type AiProvider, type AiProviderRequest, type AiProviderResponse } from '../src/ai/contracts.js';

const publicKey = createPublicKey({ key: Buffer.from('302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a', 'hex'), format: 'der', type: 'spki' });
const fixedTime = '2026-12-03T12:00:00.000Z';
const sha = (value: string) => createHash('sha256').update(value).digest('hex');

async function fixture(control = 'CTRL-001') {
  const directory = await mkdtemp(join(tmpdir(), 'covil-hom005-'));
  const bytes = await readFile(`test/controls/vlgs/${control}.vlg`);
  const ingestion = await ingest([bytes], directory, { lookup: async () => ({ status: 'found', state: 'active', subjectId: 'subject:test', publicKey }) });
  assert.equal(ingestion.status, 'ready');
  if (ingestion.status !== 'ready') throw new Error('test_fixture_not_ready');
  const round = await analyzeReadyObject(ingestion, directory, undefined, { inspectionId: `hom005-${control}`, onlyInspector: 'covil-ast' });
  return { directory, ingestion: ingestion as IngestionResult & { status: 'ready' }, round };
}

function withSyntheticResults(round: LocalRound, status: InspectorResult['status'] = 'partial', coverageBasis: InspectorResult['coverage']['basis'] = 'unknown'): LocalRound {
  const ids: InspectorId[] = ['clamav', 'yara', 'osv-scanner', 'gitleaks', 'retirejs', 'semgrep', 'text'];
  const results = round.results.map(result => result.inspector !== 'covil-ast' ? result : { ...result, status, observedAt: fixedTime, durationMs: 1, coverage: { examined: Math.max(1, result.coverage.examined), skipped: 0, basis: coverageBasis },
    evidence: [round.evidenceStore.put(Buffer.from('synthetic covil-ast evidence'), 'text/plain')] });
  for (const inspector of ids) {
    const evidence: EvidenceReference[] = [];
    if (inspector !== 'text') evidence.push(round.evidenceStore.put(Buffer.from(`synthetic ${inspector} evidence`), 'text/plain'));
    results.push({ inspector, version: 'test-1.0', status, inputSha256: round.objectSha256, configurationSha256: sha(`${inspector}:config`), rulesSha256: sha(`${inspector}:rules`), observedAt: fixedTime, durationMs: 1, findings: [], coverage: { examined: 1, skipped: 0, basis: coverageBasis }, limitations: status === 'partial' ? ['test_partial_coverage'] : [], evidence });
  }
  return { ...round, results };
}

function completeSyntheticCoverageRound(round: LocalRound): LocalRound {
  const ids: InspectorId[] = ['clamav', 'yara', 'osv-scanner', 'gitleaks', 'retirejs', 'semgrep', 'covil-ast', 'text'];
  const results = ids.map(inspector => {
    const existing = round.results.find(item => item.inspector === inspector);
    const evidence = round.evidenceStore.put(Buffer.from(`complete synthetic ${inspector} evidence`), 'text/plain');
    return { ...(existing ?? { inspector, version: 'test-1.0', inputSha256: round.objectSha256, configurationSha256: sha(`${inspector}:config`), rulesSha256: sha(`${inspector}:rules`), observedAt: fixedTime, durationMs: 1, findings: [], limitations: [] }),
      status: 'completed' as const, coverage: { examined: Math.max(1, existing?.coverage.examined ?? 0), skipped: 0, basis: 'tool-reported' as const }, evidence: [evidence] };
  });
  return { ...round, results } as LocalRound;
}

class MockProvider implements AiProvider {
  readonly providerId = 'vertex-ai' as const;
  constructor(private readonly payload?: string, private readonly onCall?: () => void) {}
  async countTokens(): Promise<number> { return 10; }
  async generate(request: AiProviderRequest): Promise<AiProviderResponse> {
    void request;
    this.onCall?.();
    return { text: this.payload ?? JSON.stringify({ summary: 'Synthetic contextual summary.', findings: [], behaviorAssessments: [], procedureAssessments: [], uncertainties: [], limitations: [], ageRating: { suggested: 'none', descriptors: [], justification: 'No rating suggested.', confidence: 0 } }), functionCalls: [] };
  }
}

async function validHom004(ingestion: IngestionResult & { status: 'ready' }, round: LocalRound, payload?: string, onCall?: () => void) {
  const config = { project: 'synthetic-project', location: 'global', model: DEFAULT_GEMINI_MODEL, remoteProcessingAuthorized: true };
  return inspectWithGemini({ inspectionId: round.inspectionId ?? 'hom005-test', ingestion, deterministicRound: round, provider: new MockProvider(payload, onCall), configuration: config });
}

test('HOM-005 validates and deterministically binds a ready object while preserving partial inspector coverage', async () => {
  const f = await fixture();
  try {
    const round = withSyntheticResults(f.round, 'partial');
    const first = consolidateOpinion({ inspectionId: round.inspectionId!, ingestion: f.ingestion, deterministicRound: round, generatedAt: fixedTime });
    const second = consolidateOpinion({ inspectionId: round.inspectionId!, ingestion: f.ingestion, deterministicRound: round, generatedAt: fixedTime });
    assert.equal(isHom005Opinion(first), true);
    assert.equal(first.verdict, 'undetermined');
    assert.equal(first.analysisStatus, 'partial');
    assert.equal(first.sourceLinkage.compatible, true);
    assert.equal(first.coverage.completeForSecurity, false);
    assert.deepEqual(first, second);
  } finally { await rm(f.directory, { recursive: true, force: true }); }
});

test('confirmed HOM-002 invalid signature rejection precedes partial or absent later stages', async () => {
  const f = await fixture();
  try {
    const ingestion = { ...f.ingestion, status: 'rejected', reason: 'signature_invalid' } as IngestionResult;
    const opinion = consolidateOpinion({ inspectionId: f.round.inspectionId!, ingestion, generatedAt: fixedTime });
    assert.equal(opinion.verdict, 'rejected');
    assert.equal(opinion.analysisStatus, 'partial');
    assert.equal(opinion.decision.ruleId, 'HOM5-002-SIGNATURE-CA');
    assert.equal(opinion.stages.hom003.status, 'not_run');
    assert.equal(opinion.stages.hom004.status, 'not_run');
  } finally { await rm(f.directory, { recursive: true, force: true }); }
});

test('a confirmed undeclared literal COVIL capability rejects despite incomplete round coverage', async () => {
  const f = await fixture('CTRL-012');
  try {
    const opinion = consolidateOpinion({ inspectionId: f.round.inspectionId!, ingestion: f.ingestion, deterministicRound: f.round, generatedAt: fixedTime });
    assert.equal(opinion.verdict, 'rejected');
    assert.equal(opinion.analysisStatus, 'partial');
    assert.equal(opinion.requirements.find(row => row.ruleId === 'HOM5-003-CAPABILITY-DECLARATION')?.state, 'violation_confirmed');
    assert.ok(opinion.findings.some(row => row.kind === 'capability-reference' && row.declared === false));
  } finally { await rm(f.directory, { recursive: true, force: true }); }
});

test('missing deterministic coverage, unverified cognitive procedures, and unavailable HOM-004 remain undetermined', async () => {
  const f = await fixture();
  try {
    const opinion = consolidateOpinion({ inspectionId: f.round.inspectionId!, ingestion: f.ingestion, deterministicRound: f.round, stageFailure: { stage: 'hom004', code: 'provider_unavailable' }, generatedAt: fixedTime });
    assert.equal(opinion.verdict, 'undetermined');
    assert.equal(opinion.stages.hom004.status, 'failed');
    assert.equal(opinion.cognitive.withheld, true);
    assert.ok(opinion.coverage.unresolvedRequiredInspectorIds.length > 0);
    assert.ok(opinion.requirements.some(row => row.ruleId === 'HOM5-004-CONTEXTUAL-SUBSIDIES' && row.state === 'insufficient'));
  } finally { await rm(f.directory, { recursive: true, force: true }); }
});

test('a HOM-004 inspection-id mismatch does not discard independently linked HOM-003 evidence', async () => {
  const f = await fixture();
  try {
    const round = withSyntheticResults(f.round);
    const contextual = await validHom004(f.ingestion, round);
    const mismatched = { ...contextual, inspectionId: 'different-inspection' };
    const opinion = consolidateOpinion({ inspectionId: round.inspectionId!, ingestion: f.ingestion, deterministicRound: round, contextualAnalysis: mismatched, generatedAt: fixedTime });
    assert.equal(opinion.sourceLinkage.compatible, false);
    assert.ok(opinion.sourceLinkage.diagnostics.includes('hom004_inspection_id_mismatch'));
    assert.equal(opinion.stages.hom003.status, 'partial');
    assert.equal(opinion.stages.hom004.status, 'incompatible');
    assert.equal(opinion.sourceLinkage.hom003ObjectSha256, round.objectSha256);
  } finally { await rm(f.directory, { recursive: true, force: true }); }
});

test('Gitleaks-derived secret material and sensitive paths are masked in consolidated deterministic indicators', async () => {
  const f = await fixture();
  try {
    const secret = 'synthetic_secret_value_1234567890';
    const path = 'src/private-config.js';
    const files = new Map(f.round.validatedFiles); files.set(path, Buffer.from(`const token = '${secret}';\n`));
    const gitleaks: InspectorResult = { inspector: 'gitleaks', version: '8.30.1', status: 'partial', inputSha256: f.round.objectSha256, configurationSha256: sha('gitleaks-config'), rulesSha256: sha('gitleaks-rules'), observedAt: fixedTime, durationMs: 1, findings: [{ kind: 'secret', value: 'secret detected', location: { path } }], coverage: { examined: 0, skipped: 0, basis: 'unknown' }, limitations: ['coverage_unknown'], evidence: [] };
    const round = { ...f.round, validatedFiles: files, results: [...f.round.results, gitleaks] } as LocalRound;
    const opinion = consolidateOpinion({ inspectionId: round.inspectionId!, ingestion: f.ingestion, deterministicRound: round, generatedAt: fixedTime });
    const publicJson = JSON.stringify(opinion);
    assert.equal(publicJson.includes(secret), false);
    assert.equal(publicJson.includes(path), false);
    assert.ok(opinion.sanitization.gitleaksFindings === 1);
  } finally { await rm(f.directory, { recursive: true, force: true }); }
});

test('package-derived secret tokens are redacted from cognitive values and age metadata', async () => {
  const f = await fixture();
  try {
    const secret = 'synthetic_secret_value_1234567890';
    const path = 'src/private-config.js';
    const files = new Map(f.round.validatedFiles); files.set(path, Buffer.from(`const token = '${secret}';\n`));
    const gitleaks: InspectorResult = { inspector: 'gitleaks', version: '8.30.1', status: 'partial', inputSha256: f.round.objectSha256, configurationSha256: sha('gitleaks-config'), rulesSha256: sha('gitleaks-rules'), observedAt: fixedTime, durationMs: 1, findings: [{ kind: 'secret', value: 'secret detected', location: { path, line: 1 } }], coverage: { examined: 1, skipped: 0, basis: 'unknown' }, limitations: ['coverage_unknown'], evidence: [] };
    const round = { ...f.round, validatedFiles: files, results: [...f.round.results, gitleaks] } as LocalRound;
    const contextual = await validHom004(f.ingestion, round);
    const sensitive = { ...contextual, ageRating: { ...contextual.ageRating, suggested: '12' as const, descriptors: ['other' as const], justification: `Context ${secret}` },
      findings: [{ id: 'ai-finding-0001', kind: 'unconfirmed_hypothesis' as const, category: 'network', title: 'Synthetic finding', severity: 'unknown' as const, confidence: 0.1, summary: secret,
        justification: `Context ${secret}`, locations: [], evidenceRefs: [], deterministicFindingRefs: [] }] };
    const opinion = consolidateOpinion({ inspectionId: round.inspectionId!, ingestion: f.ingestion, deterministicRound: round, contextualAnalysis: sensitive, generatedAt: fixedTime });
    const publicJson = JSON.stringify(opinion);
    assert.equal(publicJson.includes(secret), false);
    assert.equal(opinion.ageRating.justification?.includes(secret), false);
    assert.equal(JSON.stringify(opinion.cognitive).includes(secret), false);
  } finally { await rm(f.directory, { recursive: true, force: true }); }
});

test('incompatible HOM-003 linkage is reported and never silently combined', async () => {
  const f = await fixture();
  try {
    const mismatched = { ...f.round, inspectionId: 'other-inspection' };
    const opinion = consolidateOpinion({ inspectionId: f.round.inspectionId!, ingestion: f.ingestion, deterministicRound: mismatched, generatedAt: fixedTime });
    assert.equal(opinion.sourceLinkage.compatible, false);
    assert.ok(opinion.sourceLinkage.diagnostics.includes('hom003_inspection_id_mismatch'));
    assert.equal(opinion.stages.hom003.status, 'incompatible');
    assert.equal(opinion.verdict, 'undetermined');
    assert.equal(opinion.findings.length, 0);
  } finally { await rm(f.directory, { recursive: true, force: true }); }
});

test('duplicate normalized indicators are grouped while every inspector origin and source reference remains', async () => {
  const f = await fixture();
  try {
    const base = withSyntheticResults(f.round);
    const finding = { kind: 'static-indicator', value: 'synthetic indicator', location: { path: 'src/sample.js', line: 1 } };
    const results = base.results.map(result => result.inspector === 'covil-ast' || result.inspector === 'semgrep' ? { ...result, findings: [finding] } : result);
    const round = { ...base, results } as LocalRound;
    const opinion = consolidateOpinion({ inspectionId: round.inspectionId!, ingestion: f.ingestion, deterministicRound: round, generatedAt: fixedTime });
    const grouped = opinion.findings.find(item => item.value === 'synthetic indicator');
    assert.ok(grouped);
    assert.equal(grouped.origins.length, 2);
    assert.equal(grouped.sourceRefs.length, 2);
    assert.equal(opinion.groups.find(item => item.id === grouped.groupId)?.duplicateCount, 2);
  } finally { await rm(f.directory, { recursive: true, force: true }); }
});

test('HOM-004 hypotheses and incongruent declarations remain contextual subsídios, not confirmed violations', async () => {
  const f = await fixture();
  try {
    const round = withSyntheticResults(f.round);
    const payload = JSON.stringify({ summary: 'A possible external behavior is not confirmed.',
      findings: [{ kind: 'unconfirmed_hypothesis', category: 'network', title: 'Possible network behavior', severity: 'unknown', confidence: 0.2,
        summary: 'A package behavior may involve a remote request.', justification: 'This is an unconfirmed synthetic test hypothesis.',
        fileRefs: ['file-99999'], evidenceRefs: [], deterministicFindingRefs: [] }],
      behaviorAssessments: [], procedureAssessments: [], uncertainties: ['The behavior is unconfirmed.'], limitations: ['Synthetic test only.'],
      ageRating: { suggested: 'none', descriptors: [], justification: 'No age rating established.', confidence: 0 } });
    const contextual = await validHom004(f.ingestion, round, payload);
    const opinion = consolidateOpinion({ inspectionId: round.inspectionId!, ingestion: f.ingestion, deterministicRound: round, contextualAnalysis: contextual, generatedAt: fixedTime });
    assert.equal(opinion.verdict, 'undetermined');
    assert.ok(opinion.incongruences.some(item => item.codes.includes('file_reference_not_found')));
    assert.equal(opinion.cognitive.findings.length, 0);
    assert.ok(opinion.cognitive.investigativeItems.length >= 1);
    assert.equal(opinion.requirements.find(item => item.ruleId === 'HOM5-004-CONTEXTUAL-SUBSIDIES')?.state, 'insufficient');
    assert.equal(opinion.ageRating.state, 'not_established');
  } finally { await rm(f.directory, { recursive: true, force: true }); }
});

test('CTRL-009 acceptance profile consolidates eight partial inspectors and preserves the Gitleaks indicator without approval', async () => {
  const f = await fixture('CTRL-009');
  try {
    let round = withSyntheticResults(f.round, 'partial', 'unknown');
    const gitleaksPath = round.validatedFiles.keys().next().value as string;
    round = { ...round, results: round.results.map(result => result.inspector === 'gitleaks'
      ? { ...result, findings: [{ kind: 'secret', value: 'secret detected', location: { path: gitleaksPath } }], limitations: ['coverage_unknown'] } : result) };
    const context = buildAiContext({ inspectionId: round.inspectionId!, ingestion: f.ingestion, round, maxContextBytes: 384 * 1024, remoteProcessingAuthorized: true });
    const domainMap: Record<string, InspectorId[]> = {
      'general-analysis': ['clamav', 'yara', 'osv-scanner', 'gitleaks', 'retirejs', 'semgrep', 'covil-ast'],
      'data-flow': ['covil-ast', 'semgrep'], 'network-access': ['semgrep'], 'capability-analysis': ['covil-ast'],
      'code-obfuscation': ['semgrep', 'covil-ast'], 'behavioral-analysis': ['semgrep', 'covil-ast'],
      'dependency-analysis': ['osv-scanner', 'retirejs'], 'secret-analysis': ['gitleaks'], 'age-rating': ['text'],
      consolidation: ['clamav', 'yara', 'osv-scanner', 'gitleaks', 'retirejs', 'semgrep', 'covil-ast'],
    };
    const procedures = context.procedurePlan.procedures.filter(row => row.state === 'selected').map(row => ({ procedureId: row.id, state: 'addressed', rationale: 'Synthetic CTRL-009 stage correlation only.', fileRefs: [],
      evidenceRefs: (domainMap[row.id] ?? []).map(id => `evidence-${id}-0001`), deterministicFindingRefs: [] }));
    const contextual = await validHom004(f.ingestion, round, JSON.stringify({ summary: 'Synthetic partial analysis.', findings: [], behaviorAssessments: [], procedureAssessments: procedures, uncertainties: [], limitations: ['synthetic_partial_fixture'], ageRating: { suggested: 'none', descriptors: [], justification: 'No rating established.', confidence: 0 } }));
    const opinion = consolidateOpinion({ inspectionId: round.inspectionId!, ingestion: f.ingestion, deterministicRound: round, contextualAnalysis: contextual, generatedAt: fixedTime });
    assert.equal(opinion.verdict, 'undetermined');
    assert.equal(opinion.stages.hom003.inspectors.length, 8);
    assert.ok(opinion.stages.hom003.inspectors.every(row => row.status === 'partial'));
    assert.ok(opinion.stages.hom003.inspectors.every(row => /^[a-f0-9]{64}$/.test(row.rulesSha256 ?? '') && /^[a-f0-9]{64}$/.test(row.configurationSha256 ?? '') && row.inputSha256 === round.objectSha256));
    assert.ok(opinion.stages.hom003.inspectors.every(row => row.durationMs === 1 && row.observedAt === fixedTime));
    assert.equal(opinion.sanitization.gitleaksFindings, 1);
    assert.equal(opinion.coverage.completeForSecurity, false);
    assert.ok(opinion.stages.hom004.procedureCoverage.some(row => row.declared === 'addressed' && row.validation === 'unverified'), JSON.stringify({ h4: contextual.state, stage: opinion.stages.hom004.status, linkage: opinion.sourceLinkage.diagnostics, procedures: opinion.stages.hom004.procedureCoverage }));
    assert.equal(opinion.ageRating.state, 'not_established');
  } finally { await rm(f.directory, { recursive: true, force: true }); }
});

test('invalid inspection identifiers and timestamps fail closed', () => {
  const base = { inspectionId: 'bad id', ingestion: { status: 'refused', reason: 'invalid', steps: [], skipped: [], limitations: [] } as IngestionResult, generatedAt: fixedTime };
  assert.throws(() => consolidateOpinion(base), /invalid_inspection_id/);
  assert.throws(() => consolidateOpinion({ ...base, inspectionId: 'valid', generatedAt: 'not-a-date' }), /invalid_generated_at/);
});

test('decision precedence exposes all four verdict states without risk scoring', () => {
  assert.equal(resolveOpinionVerdict([{ applicable: true, state: 'violation_confirmed' }, { applicable: true, state: 'insufficient' }], true), 'rejected');
  assert.equal(resolveOpinionVerdict([{ applicable: true, state: 'insufficient' }], true), 'undetermined');
  assert.equal(resolveOpinionVerdict([{ applicable: true, state: 'satisfied' }], true), 'review_required');
  assert.equal(resolveOpinionVerdict([{ applicable: true, state: 'satisfied' }, { applicable: false, state: 'not_applicable' }], false), 'approved');
  assert.equal(resolveOpinionVerdict([{ applicable: true, state: 'not_applicable' }], false), 'undetermined');
  assert.equal(resolveOpinionVerdict([], false), 'undetermined');
});

test('traceable unresolved contextual issue can produce review_required only after applicable mandatory requirements are demonstrated', async () => {
  const f = await fixture();
  try {
    const round = completeSyntheticCoverageRound(f.round);
    const config = { project: 'synthetic-project', location: 'global', model: DEFAULT_GEMINI_MODEL, remoteProcessingAuthorized: true };
    const context = buildAiContext({ inspectionId: round.inspectionId!, ingestion: f.ingestion, round, maxContextBytes: 384 * 1024, remoteProcessingAuthorized: true });
    const domainMap: Record<string, InspectorId[]> = {
      'general-analysis': ['clamav', 'yara', 'osv-scanner', 'gitleaks', 'retirejs', 'semgrep', 'covil-ast'],
      'data-flow': ['covil-ast', 'semgrep'], 'network-access': ['semgrep'], 'capability-analysis': ['covil-ast'],
      'code-obfuscation': ['semgrep', 'covil-ast'], 'behavioral-analysis': ['semgrep', 'covil-ast'],
      'dependency-analysis': ['osv-scanner', 'retirejs'], 'secret-analysis': ['gitleaks'], 'age-rating': ['text'],
      consolidation: ['clamav', 'yara', 'osv-scanner', 'gitleaks', 'retirejs', 'semgrep', 'covil-ast'],
    };
    const procedures = context.procedurePlan.procedures.filter(row => row.state === 'selected').map(row => ({ procedureId: row.id, state: 'addressed', rationale: 'Synthetic procedure output with correlated deterministic evidence.', fileRefs: [],
      evidenceRefs: (domainMap[row.id] ?? []).map(id => `evidence-${id}-0001`), deterministicFindingRefs: [] }));
    const payload = JSON.stringify({ summary: 'A bounded unresolved contextual question remains.', findings: [{ kind: 'unconfirmed_hypothesis', category: 'behavior', title: 'Unresolved synthetic question', severity: 'unknown', confidence: 0.2, summary: 'A behavior may warrant distributor review.', justification: 'This is an unconfirmed synthetic hypothesis.', fileRefs: [], evidenceRefs: ['evidence-covil-ast-0001'], deterministicFindingRefs: [] }],
      behaviorAssessments: [], procedureAssessments: procedures, uncertainties: ['The behavior remains unconfirmed.'], limitations: [], ageRating: { suggested: 'none', descriptors: [], justification: 'No rating established.', confidence: 0 } });
    const contextual = await inspectWithGemini({ inspectionId: round.inspectionId!, ingestion: f.ingestion, deterministicRound: round, provider: new MockProvider(payload), configuration: config });
    const opinion = consolidateOpinion({ inspectionId: round.inspectionId!, ingestion: f.ingestion, deterministicRound: round, contextualAnalysis: contextual, generatedAt: fixedTime });
    assert.equal(opinion.verdict, 'review_required', JSON.stringify({ contextual: contextual.state, procedures: opinion.stages.hom004.procedureCoverage, unmet: opinion.requirements.filter(row => row.applicable && row.state === 'insufficient').map(row => [row.ruleId, row.rationaleCode, row.limitations]) }));
    assert.equal(opinion.analysisStatus, 'partial');
    assert.ok(opinion.humanReviewQuestions.some(item => item.rationaleCode === 'traceable_unconfirmed_contextual_hypothesis_for_operator_review'));
    assert.equal(opinion.requirements.find(item => item.ruleId === 'HOM5-004-CONTEXTUAL-SUBSIDIES')?.state, 'satisfied');
  } finally { await rm(f.directory, { recursive: true, force: true }); }
});

test('approved is possible only with synthetic complete applicable coverage, bound contextual output, and no unmet mandatory requirement', async () => {
  const f = await fixture();
  try {
    const round = completeSyntheticCoverageRound(f.round);
    const context = buildAiContext({ inspectionId: round.inspectionId!, ingestion: f.ingestion, round, maxContextBytes: 384 * 1024, remoteProcessingAuthorized: true });
    const domainMap: Record<string, InspectorId[]> = {
      'general-analysis': ['clamav', 'yara', 'osv-scanner', 'gitleaks', 'retirejs', 'semgrep', 'covil-ast'],
      'data-flow': ['covil-ast', 'semgrep'], 'network-access': ['semgrep'], 'capability-analysis': ['covil-ast'],
      'code-obfuscation': ['semgrep', 'covil-ast'], 'behavioral-analysis': ['semgrep', 'covil-ast'],
      'dependency-analysis': ['osv-scanner', 'retirejs'], 'secret-analysis': ['gitleaks'], 'age-rating': ['text'],
      consolidation: ['clamav', 'yara', 'osv-scanner', 'gitleaks', 'retirejs', 'semgrep', 'covil-ast'],
    };
    const procedures = context.procedurePlan.procedures.filter(row => row.state === 'selected').map(row => ({ procedureId: row.id, state: 'addressed', rationale: 'Synthetic procedure output with domain references.', fileRefs: [],
      evidenceRefs: (domainMap[row.id] ?? []).map(id => `evidence-${id}-0001`), deterministicFindingRefs: [] }));
    const fileRef = context.files[0]!.fileRef;
    const payload = JSON.stringify({ summary: 'Synthetic contextual interpretation with traceable input.',
      findings: [{ kind: 'contextual_interpretation', category: 'behavior', title: 'Bound synthetic observation', severity: 'informational', confidence: 0.5,
        summary: 'A benign synthetic behavior is described.', justification: 'This synthetic observation references an existing file and evidence.', fileRefs: [fileRef], evidenceRefs: ['evidence-covil-ast-0001'], deterministicFindingRefs: [] }],
      behaviorAssessments: [], procedureAssessments: procedures, uncertainties: [], limitations: [],
      ageRating: { suggested: 'none', descriptors: [], justification: 'No rating established.', confidence: 0 } });
    const contextual = await validHom004(f.ingestion, round, payload);
    const opinion = consolidateOpinion({ inspectionId: round.inspectionId!, ingestion: f.ingestion, deterministicRound: round, contextualAnalysis: contextual, generatedAt: fixedTime });
    assert.equal(opinion.verdict, 'approved');
    assert.equal(opinion.analysisStatus, 'partial');
    assert.ok(opinion.requirements.filter(row => row.applicable).every(row => row.state === 'satisfied'));
    assert.equal(opinion.ageRating.state, 'not_established');
  } finally { await rm(f.directory, { recursive: true, force: true }); }
});

test('confirmed rejection outranks operational and coverage insufficiency for every H2 rejection class', async () => {
  const f = await fixture();
  try {
    for (const reason of ['invalid_zip', 'invalid_sdp', 'invalid_vlg', 'signature_missing', 'signature_invalid', 'key_revoked', 'key_suspended']) {
      const ingestion = { ...f.ingestion, status: 'rejected', reason } as IngestionResult;
      const opinion = consolidateOpinion({ inspectionId: f.round.inspectionId!, ingestion, generatedAt: fixedTime });
      assert.equal(opinion.verdict, 'rejected', reason);
      assert.equal(opinion.stages.hom003.status, 'not_run');
      assert.equal(opinion.stages.hom004.status, 'not_run');
    }
  } finally { await rm(f.directory, { recursive: true, force: true }); }
});

test('private evidence corruption is an insufficiency and does not erase preserved deterministic indicators', async () => {
  const f = await fixture('CTRL-012');
  try {
    const round = withSyntheticResults(f.round);
    round.evidenceStore.clear();
    const opinion = consolidateOpinion({ inspectionId: round.inspectionId!, ingestion: f.ingestion, deterministicRound: round, generatedAt: fixedTime });
    assert.equal(opinion.verdict, 'rejected'); // confirmed capability evidence has precedence over the evidence-store failure
    assert.equal(opinion.stages.hom003.evidenceIntegrity, 'failed');
    assert.ok(opinion.findings.length > 0);
    assert.ok(opinion.limitations.includes('private_evidence_integrity_verification_failed'));
  } finally { await rm(f.directory, { recursive: true, force: true }); }
});

test('HOM-004 contract corruption is isolated and cannot erase matching HOM-003 results', async () => {
  const f = await fixture();
  try {
    const round = withSyntheticResults(f.round);
    const valid = await validHom004(f.ingestion, round);
    const invalid = { ...valid, state: 'invalid-state' } as unknown as typeof valid;
    const opinion = consolidateOpinion({ inspectionId: round.inspectionId!, ingestion: f.ingestion, deterministicRound: round, contextualAnalysis: invalid, generatedAt: fixedTime });
    assert.ok(opinion.sourceLinkage.diagnostics.includes('hom004_result_contract_invalid'));
    assert.equal(opinion.stages.hom003.status, 'partial');
    assert.equal(opinion.stages.hom004.status, 'incompatible');
    assert.ok(opinion.stages.hom003.inspectors.length > 0);
    assert.equal(opinion.verdict, 'undetermined');
  } finally { await rm(f.directory, { recursive: true, force: true }); }
});

test('pipeline consolidates non-ready HOM-002 without invoking the provider', async () => {
  let providerCalls = 0;
  const refused = { status: 'refused', reason: 'input_too_large', steps: ['receive'], skipped: [], limitations: [] } as IngestionResult;
  const result = await runHom004Pipeline({ inspectionId: 'hom005-refused', ingestion: refused, quarantineDirectory: '/not-used',
    provider: { providerId: 'vertex-ai', async countTokens() { providerCalls++; return 0; }, async generate() { providerCalls++; return { text: '{}', functionCalls: [] }; } },
    configuration: {} as never });
  assert.equal(result.opinion.verdict, 'undetermined');
  assert.equal(result.opinion.analysisStatus, 'failed');
  assert.equal(result.opinion.stages.hom003.status, 'not_run');
  assert.equal(result.opinion.stages.hom004.status, 'not_run');
  assert.equal(providerCalls, 0);
});

test('pipeline preserves HOM-003 and produces an undetermined opinion when HOM-004 config is invalid', async () => {
  const f = await fixture();
  try {
    let providerCalls = 0;
    const result = await runHom004Pipeline({ inspectionId: f.round.inspectionId!, ingestion: f.ingestion, quarantineDirectory: f.directory,
      provider: { providerId: 'vertex-ai', async countTokens() { providerCalls++; return 0; }, async generate() { providerCalls++; return { text: '{}', functionCalls: [] }; } },
      configuration: {} as never, deterministicOptions: { onlyInspector: 'covil-ast' } });
    assert.equal(result.state, 'partial');
    assert.ok(result.deterministicRound);
    assert.equal(result.opinion.stages.hom003.status, 'partial');
    assert.equal(result.opinion.stages.hom004.status, 'failed');
    assert.equal(result.opinion.verdict, 'undetermined');
    assert.equal(result.failure, 'hom004_configuration_invalid');
    assert.equal(providerCalls, 0);
  } finally { await rm(f.directory, { recursive: true, force: true }); }
});
