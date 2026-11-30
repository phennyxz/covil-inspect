import type { IngestionResult } from '../ingest.js';
import { readQuarantine } from '../receive.js';
import { strictJson, validateSdp } from '../sdp.js';
import { validateVlg } from '../vlg.js';
import { readZip } from '../zip.js';
import { performance } from 'node:perf_hooks';
import ts from 'typescript';
import { analyzeCapabilities, analyzeText, type LocalAnalysis, TEXT_DICTIONARY_VERSION, TEXT_RULES_SHA256, AST_RULES_SHA256, LOCAL_CONFIG_SHA256 } from './local-analysis.js';
import type { InspectorId, InspectorResult } from './contracts.js';
import { inspectClamAv } from './clamav.js';
import { EvidenceStore } from './evidence-store.js';
import { withMaterializedFiles } from './materialize.js';
import { inspectYara, type YaraRules } from './yara.js';
import { inspectGitleaks, inspectOsvScanner, inspectRetireJs, inspectSemgrep, type ExternalToolConfig } from './external-adapters.js';
import { InspectionBudget } from './budget.js';

export interface LocalRound {
  status: 'partial';
  objectSha256: string;
  capabilityAnalysis: LocalAnalysis;
  textAnalysis: LocalAnalysis;
  dictionaryVersion: string;
  results: InspectorResult[];
  evidenceStore: EvidenceStore;
  limitations: string[];
  budget: ReturnType<InspectionBudget['snapshot']>;
}

export interface LocalRoundOptions { yaraRules?: YaraRules; externalTools?: ExternalToolConfig; onlyInspector?: InspectorId }

/** Runs the fixed deterministic HOM-003 sequence on validated, privately materialized input. */
export async function analyzeReadyObject(result: IngestionResult, quarantineDirectory: string, signal?: AbortSignal, options: LocalRoundOptions = {}): Promise<LocalRound> {
  if (result.status !== 'ready') throw new Error('HOM-002 readiness required');
  const budget = new InspectionBudget();
  const activeSignal = AbortSignal.any([...(signal ? [signal] : []), budget.deadlineSignal]);
  budget.chargeInputBytes(result.receipt.size);
  const original = await readQuarantine(quarantineDirectory, result.receipt);
  budget.check();
  const files = await readZip(original);
  budget.chargeExpandedBytes([...files.values()].reduce((sum, bytes) => sum + bytes.length, 0), files.size);
  const sdp = validateSdp(files);
  validateVlg(sdp);
  const manifest = strictJson(files.get('manifest.json')!) as { capabilities: { required: string[]; optional: string[] } };
  const declared = new Set([...manifest.capabilities.required, ...manifest.capabilities.optional]);
  const evidenceStore = new EvidenceStore();
  const externalTools = options.externalTools ?? {};
  const selected = options.onlyInspector;
  const external = selected === 'covil-ast' || selected === 'text' ? [] : await withMaterializedFiles(files, async directory => {
    const paths = new Set(files.keys());
    const inspectors: InspectorResult[] = [];
    if (!selected || selected === 'clamav') inspectors.push(await inspectClamAv(directory, paths, result.receipt.sha256, evidenceStore, activeSignal, budget, externalTools.clamav));
    if (!selected || selected === 'yara') inspectors.push(await inspectYara(directory, paths, result.receipt.sha256, evidenceStore, options.yaraRules, activeSignal, budget));
    if (!selected || selected === 'osv-scanner') inspectors.push(await inspectOsvScanner(directory, paths, result.receipt.sha256, evidenceStore, externalTools, activeSignal, budget));
    if (!selected || selected === 'gitleaks') inspectors.push(await inspectGitleaks(directory, paths, result.receipt.sha256, evidenceStore, externalTools, activeSignal, budget));
    if (!selected || selected === 'retirejs') inspectors.push(await inspectRetireJs(directory, paths, result.receipt.sha256, evidenceStore, externalTools, activeSignal, budget));
    if (!selected || selected === 'semgrep') inspectors.push(await inspectSemgrep(directory, paths, result.receipt.sha256, evidenceStore, externalTools, activeSignal, budget));
    return inspectors;
  }, budget);
  const startedAst = performance.now();
  const capabilityAnalysis = analyzeCapabilities(files, declared);
  const astDuration = performance.now() - startedAst;
  const startedText = performance.now();
  const textAnalysis = analyzeText(files);
  const textDuration = performance.now() - startedText;
  const observedAt = new Date().toISOString();
  const results: InspectorResult[] = [...external];
  if (!selected || selected === 'covil-ast') results.push({ inspector: 'covil-ast', version: `1.1.0;typescript=${ts.version};parse5=8.1.1`, status: 'partial', inputSha256: result.receipt.sha256, configurationSha256: LOCAL_CONFIG_SHA256, rulesSha256: AST_RULES_SHA256, observedAt, durationMs: astDuration, findings: capabilityAnalysis.findings, coverage: { ...capabilityAnalysis.coverage, basis: 'submitted-files' }, limitations: capabilityAnalysis.limitations, evidence: [] });
  if (!selected || selected === 'text') results.push({ inspector: 'text', version: TEXT_DICTIONARY_VERSION, status: 'partial', inputSha256: result.receipt.sha256, configurationSha256: LOCAL_CONFIG_SHA256, rulesSha256: TEXT_RULES_SHA256, observedAt, durationMs: textDuration, findings: textAnalysis.findings, coverage: { ...textAnalysis.coverage, basis: 'submitted-files' }, limitations: textAnalysis.limitations, evidence: [] });
  return { status: 'partial', objectSha256: result.receipt.sha256, capabilityAnalysis, textAnalysis, dictionaryVersion: TEXT_DICTIONARY_VERSION, results, evidenceStore,
    limitations: ['cache_reuse_disabled_until_completed_results_include_reusable_evidence', 'tool_coverage_is_partial_without_per_file_accounting'], budget: budget.snapshot() };
}
