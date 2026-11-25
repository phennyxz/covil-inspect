import type { IngestionResult } from '../ingest.js';
import { readQuarantine } from '../receive.js';
import { strictJson, validateSdp } from '../sdp.js';
import { validateVlg } from '../vlg.js';
import { readZip } from '../zip.js';
import { performance } from 'node:perf_hooks';
import { createHash } from 'node:crypto';
import ts from 'typescript';
import { analyzeCapabilities, analyzeText, type LocalAnalysis, TEXT_DICTIONARY_VERSION, TEXT_RULES_SHA256, AST_RULES_SHA256, LOCAL_CONFIG_SHA256 } from './local-analysis.js';
import type { InspectorResult } from './contracts.js';
import { inspectClamAv } from './clamav.js';
import { EvidenceStore } from './evidence-store.js';
import { withMaterializedFiles } from './materialize.js';
import { inspectYara, type YaraRules } from './yara.js';

export interface LocalRound {
  status: 'partial';
  objectSha256: string;
  capabilityAnalysis: LocalAnalysis;
  textAnalysis: LocalAnalysis;
  dictionaryVersion: string;
  results: InspectorResult[];
  evidenceStore: EvidenceStore;
  limitations: string[];
}

/** Preliminary internal analyses; not the complete HOM-003 inspection round. */
export async function analyzeReadyObject(result: IngestionResult, quarantineDirectory: string, signal?: AbortSignal, yaraRules?: YaraRules): Promise<LocalRound> {
  if (result.status !== 'ready') throw new Error('HOM-002 readiness required');
  const original = await readQuarantine(quarantineDirectory, result.receipt);
  const files = await readZip(original);
  const sdp = validateSdp(files);
  validateVlg(sdp);
  const manifest = strictJson(files.get('manifest.json')!) as { capabilities: { required: string[]; optional: string[] } };
  const declared = new Set([...manifest.capabilities.required, ...manifest.capabilities.optional]);
  const evidenceStore = new EvidenceStore();
  const [clamav, yara] = await withMaterializedFiles(files, async directory => {
    const paths = new Set(files.keys());
    return [await inspectClamAv(directory, paths, result.receipt.sha256, evidenceStore, signal), await inspectYara(directory, paths, result.receipt.sha256, evidenceStore, yaraRules, signal)] as const;
  });
  const startedAst = performance.now();
  const capabilityAnalysis = analyzeCapabilities(files, declared);
  const astDuration = performance.now() - startedAst;
  const startedText = performance.now();
  const textAnalysis = analyzeText(files);
  const textDuration = performance.now() - startedText;
  const observedAt = new Date().toISOString();
  const missingHash = createHash('sha256').update('inspector-not-implemented').digest('hex');
  const skipped: InspectorResult[] = (['osv-scanner', 'gitleaks', 'retirejs', 'semgrep'] as const).map(inspector => ({
    inspector, version: 'not-implemented', status: 'skipped', inputSha256: result.receipt.sha256, configurationSha256: missingHash, rulesSha256: missingHash, observedAt, durationMs: 0, findings: [], coverage: { examined: 0, skipped: files.size }, limitations: ['inspector_not_implemented'], evidence: [],
  }));
  const results: InspectorResult[] = [clamav, yara,
    ...skipped,
    { inspector: 'covil-ast', version: `1.1.0;typescript=${ts.version};parse5=8.1.1`, status: 'partial', inputSha256: result.receipt.sha256, configurationSha256: LOCAL_CONFIG_SHA256, rulesSha256: AST_RULES_SHA256, observedAt, durationMs: astDuration, findings: capabilityAnalysis.findings, coverage: capabilityAnalysis.coverage, limitations: capabilityAnalysis.limitations, evidence: [] },
    { inspector: 'text', version: TEXT_DICTIONARY_VERSION, status: 'partial', inputSha256: result.receipt.sha256, configurationSha256: LOCAL_CONFIG_SHA256, rulesSha256: TEXT_RULES_SHA256, observedAt, durationMs: textDuration, findings: textAnalysis.findings, coverage: textAnalysis.coverage, limitations: textAnalysis.limitations, evidence: [] },
  ];
  return { status: 'partial', objectSha256: result.receipt.sha256, capabilityAnalysis, textAnalysis, dictionaryVersion: TEXT_DICTIONARY_VERSION, results, evidenceStore,
    limitations: ['four_external_inspectors_not_run', 'evidence_consolidation_and_reuse_not_implemented'] };
}
