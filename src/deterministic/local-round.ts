import type { IngestionResult } from '../ingest.js';
import { readQuarantine } from '../receive.js';
import { strictJson, validateSdp } from '../sdp.js';
import { validateVlg } from '../vlg.js';
import { readZip } from '../zip.js';
import { randomUUID } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import ts from 'typescript';
import { analyzeCapabilities, analyzeText, type LocalAnalysis, TEXT_DICTIONARY_VERSION, TEXT_RULES_SHA256, AST_RULES_SHA256, LOCAL_CONFIG_SHA256 } from './local-analysis.js';
import { INSPECTORS, type InspectorId, type InspectorResult } from './contracts.js';
import { inspectClamAv } from './clamav.js';
import { EvidenceStore } from './evidence-store.js';
import { withMaterializedFiles } from './materialize.js';
import { inspectYara, type YaraRules } from './yara.js';
import { inspectGitleaks, inspectOsvScanner, inspectRetireJs, inspectSemgrep, type ExternalToolConfig } from './external-adapters.js';
import { InspectionBudget } from './budget.js';
import { CoverageMatrix } from './coverage-matrix.js';
import { CoverageFragmentStore } from './coverage-fragments.js';
import { attachCoverageAudit } from './coverage-audit.js';

export interface LocalRound {
  status: 'partial';
  /** Stable correlation key assigned by the orchestration pipeline; null for standalone diagnostics. */
  inspectionId: string | null;
  objectSha256: string;
  capabilityAnalysis: LocalAnalysis;
  textAnalysis: LocalAnalysis;
  dictionaryVersion: string;
  results: InspectorResult[];
  evidenceStore: EvidenceStore;
  limitations: string[];
  budget: ReturnType<InspectionBudget['snapshot']>;
  activity?: ReturnType<InspectionBudget['activity']['snapshot']>;
  /** Validated in-memory package files; kept only for the current inspection orchestration. */
  validatedFiles: ReadonlyMap<string, Buffer>;
  /** A bounded, allowlisted rerun over selected validated paths using this round's budget and evidence store. */
  runAdditionalInspector(inspector: InspectorId, paths: readonly string[]): Promise<InspectorResult>;
}

export type InspectorObservation = { inspector: InspectorId; state: 'started' } | { inspector: InspectorId; state: 'completed'; result: InspectorResult };
export interface LocalRoundOptions { inspectionId?: string; yaraRules?: YaraRules; externalTools?: ExternalToolConfig; onlyInspector?: InspectorId; onlyPaths?: readonly string[]; budget?: InspectionBudget; evidenceStore?: EvidenceStore; onInspectorObservation?: (event: InspectorObservation) => void }

/** Runs the fixed deterministic HOM-003 sequence on validated, privately materialized input. */
export async function analyzeReadyObject(result: IngestionResult, quarantineDirectory: string, signal?: AbortSignal, options: LocalRoundOptions = {}): Promise<LocalRound> {
  if (result.status !== 'ready') throw new Error('HOM-002 readiness required');
  const budget = options.budget ?? new InspectionBudget();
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
  const evidenceStore = options.evidenceStore ?? new EvidenceStore();
  const externalTools = options.externalTools ?? {};
  const selected = options.onlyInspector;
  if (options.onlyPaths && (!selected || options.onlyPaths.length < 1 || options.onlyPaths.length > 12 || new Set(options.onlyPaths).size !== options.onlyPaths.length || options.onlyPaths.some(path => !files.has(path)))) throw new Error('invalid_inspector_scope');
  const selectedFiles = options.onlyPaths ? new Map(options.onlyPaths.map(path => [path, files.get(path)!])) : files;
  const initialRoundId=randomUUID();
  const matrix=options.inspectionId&&result.evidence?new CoverageMatrix(options.inspectionId,result.receipt.sha256,result.evidence.inventorySha256,files,evidenceStore):undefined;
  const fragments=new CoverageFragmentStore(evidenceStore);
  const attachActivity=(inspected:InspectorResult,roundId:string,invocationId:string,previous:Set<string>,startedAt:string,scope:readonly string[]):InspectorResult=>{
    const operations=budget.activity.snapshot().filter(item=>!previous.has(item.operationId)&&item.inspectorId===inspected.inspector);
    try {
      const evidence=evidenceStore.put(Buffer.from(JSON.stringify({schemaVersion:'covil.activity/0.1',inspectionId:options.inspectionId??null,objectSha256:result.receipt.sha256,roundId,invocationId,inspectorId:inspected.inspector,operations})),'application/json');
      const recorded={...inspected,evidence:[...inspected.evidence,evidence]};
      if(!matrix)return recorded;
      try {
        const ledger=matrix.append({roundId,kind:roundId===initialRoundId?'initial':'complementary',invocationId,startedAt,endedAt:new Date().toISOString(),scope,result:recorded,operations,activityEvidence:evidence});
        const index=fragments.publish(ledger);
        return {...recorded,evidence:[...recorded.evidence,index]};
      } catch {return {...recorded,limitations:[...recorded.limitations,'coverage_matrix_unavailable']};}
    } catch { return {...inspected,limitations:[...inspected.limitations,'activity_evidence_unavailable']}; }
  };
  const previousOperations=()=>new Set(budget.activity.snapshot().map(item=>item.operationId));
  const external = selected === 'covil-ast' || selected === 'text' ? [] : await withMaterializedFiles(selectedFiles, async directory => {
    const paths = new Set(selectedFiles.keys());
    const inspectors: InspectorResult[] = [];
    const runExternal = async (inspector: InspectorId, run: () => Promise<InspectorResult>) => {
      options.onInspectorObservation?.({ inspector, state: 'started' });
      const previous=previousOperations(),invocationId=randomUUID(),startedAt=new Date().toISOString();
      const inspected = attachActivity(attachCoverageAudit(await run(), selectedFiles, evidenceStore),initialRoundId,invocationId,previous,startedAt,[...selectedFiles.keys()]);
      inspectors.push(inspected);
      options.onInspectorObservation?.({ inspector, state: 'completed', result: inspected });
    };
    if (!selected || selected === 'clamav') await runExternal('clamav', () => inspectClamAv(directory, paths, result.receipt.sha256, evidenceStore, activeSignal, budget, externalTools.clamav));
    if (!selected || selected === 'yara') await runExternal('yara', () => inspectYara(directory, paths, result.receipt.sha256, evidenceStore, options.yaraRules, activeSignal, budget));
    if (!selected || selected === 'osv-scanner') await runExternal('osv-scanner', () => inspectOsvScanner(directory, paths, result.receipt.sha256, evidenceStore, externalTools, activeSignal, budget));
    if (!selected || selected === 'gitleaks') await runExternal('gitleaks', () => inspectGitleaks(directory, paths, result.receipt.sha256, evidenceStore, externalTools, activeSignal, budget));
    if (!selected || selected === 'retirejs') await runExternal('retirejs', () => inspectRetireJs(directory, paths, result.receipt.sha256, evidenceStore, externalTools, activeSignal, budget));
    if (!selected || selected === 'semgrep') await runExternal('semgrep', () => inspectSemgrep(directory, paths, result.receipt.sha256, evidenceStore, externalTools, activeSignal, budget));
    return inspectors;
  }, budget);
  const observedAt = new Date().toISOString();
  const results: InspectorResult[] = [...external];
  if (!selected || selected === 'covil-ast') options.onInspectorObservation?.({ inspector: 'covil-ast', state: 'started' });
  const runInternal = <T>(inspector: InspectorId, run: () => T): T => {
    const id=budget.activity.request('internal_analysis',inspector);
    budget.activity.start(id);
    try { const value=run(); budget.activity.finish(id,'completed'); return value; }
    catch(error) { budget.activity.finish(id,'failed',null,'internal_analysis_failed'); throw error; }
  };
  const previousAst=previousOperations(),astStartedAt=new Date().toISOString();
  const startedAst = performance.now();
  const capabilityAnalysis = runInternal('covil-ast',()=>analyzeCapabilities(selectedFiles, declared));
  const astDuration = performance.now() - startedAst;
  if (!selected || selected === 'covil-ast') {
    const inspected: InspectorResult = { inspector: 'covil-ast', version: `1.1.0;typescript=${ts.version};parse5=8.1.1`, status: 'partial', inputSha256: result.receipt.sha256, configurationSha256: LOCAL_CONFIG_SHA256, rulesSha256: AST_RULES_SHA256, observedAt, durationMs: astDuration, findings: capabilityAnalysis.findings, coverage: { ...capabilityAnalysis.coverage, basis: 'submitted-files' }, limitations: capabilityAnalysis.limitations, evidence: [] };
    const audited = attachActivity(attachCoverageAudit(inspected, selectedFiles, evidenceStore),initialRoundId,randomUUID(),previousAst,astStartedAt,[...selectedFiles.keys()]);
    results.push(audited);
    options.onInspectorObservation?.({ inspector: 'covil-ast', state: 'completed', result: audited });
  }
  if (!selected || selected === 'text') options.onInspectorObservation?.({ inspector: 'text', state: 'started' });
  const previousText=previousOperations(),textStartedAt=new Date().toISOString();
  const startedText = performance.now();
  const textAnalysis = runInternal('text',()=>analyzeText(selectedFiles));
  const textDuration = performance.now() - startedText;
  if (!selected || selected === 'text') {
    const inspected: InspectorResult = { inspector: 'text', version: TEXT_DICTIONARY_VERSION, status: 'partial', inputSha256: result.receipt.sha256, configurationSha256: LOCAL_CONFIG_SHA256, rulesSha256: TEXT_RULES_SHA256, observedAt, durationMs: textDuration, findings: textAnalysis.findings, coverage: { ...textAnalysis.coverage, basis: 'submitted-files' }, limitations: textAnalysis.limitations, evidence: [] };
    const audited = attachActivity(attachCoverageAudit(inspected, selectedFiles, evidenceStore),initialRoundId,randomUUID(),previousText,textStartedAt,[...selectedFiles.keys()]);
    results.push(audited);
    options.onInspectorObservation?.({ inspector: 'text', state: 'completed', result: audited });
  }
  const runAdditionalInspectorRaw = async (inspector: InspectorId, paths: readonly string[]): Promise<InspectorResult> => {
    const definition = INSPECTORS.find(item => item.id === inspector);
    if (!definition?.additionalAnalysis || paths.length < 1 || paths.length > 12 || new Set(paths).size !== paths.length || paths.some(path => !files.has(path))) throw new Error('additional_analysis_not_authorized');
    const scope = new Map(paths.map(path => [path, files.get(path)!]));
    const active = AbortSignal.any([...(signal ? [signal] : []), budget.deadlineSignal]);
    budget.check(active);
    if (inspector === 'covil-ast') {
      const started = performance.now();
      const analysis = runInternal('covil-ast',()=>analyzeCapabilities(scope, declared));
      return { inspector, version: `1.1.0;typescript=${ts.version};parse5=8.1.1`, status: 'partial', inputSha256: result.receipt.sha256, configurationSha256: LOCAL_CONFIG_SHA256, rulesSha256: AST_RULES_SHA256, observedAt: new Date().toISOString(), durationMs: performance.now() - started, findings: analysis.findings, coverage: { ...analysis.coverage, basis: 'submitted-files' }, limitations: analysis.limitations, evidence: [] };
    }
    return withMaterializedFiles(scope, async directory => {
      const pathSet = new Set(scope.keys());
      switch (inspector) {
        case 'clamav': return inspectClamAv(directory, pathSet, result.receipt.sha256, evidenceStore, active, budget, externalTools.clamav);
        case 'yara': return inspectYara(directory, pathSet, result.receipt.sha256, evidenceStore, options.yaraRules, active, budget);
        case 'osv-scanner': return inspectOsvScanner(directory, pathSet, result.receipt.sha256, evidenceStore, externalTools, active, budget);
        case 'gitleaks': return inspectGitleaks(directory, pathSet, result.receipt.sha256, evidenceStore, externalTools, active, budget);
        case 'retirejs': return inspectRetireJs(directory, pathSet, result.receipt.sha256, evidenceStore, externalTools, active, budget);
        case 'semgrep': return inspectSemgrep(directory, pathSet, result.receipt.sha256, evidenceStore, externalTools, active, budget);
        case 'text': throw new Error('additional_analysis_not_authorized');
      }
    }, budget, active);
  };
  const runAdditionalInspector:LocalRound['runAdditionalInspector']=async(inspector,paths)=>{
    const previous=previousOperations(),roundId=randomUUID(),invocationId=randomUUID(),startedAt=new Date().toISOString();
    const inspected=await runAdditionalInspectorRaw(inspector,paths);
    return attachActivity(inspected,roundId,invocationId,previous,startedAt,paths);
  };
  return { status: 'partial', inspectionId: options.inspectionId ?? null, objectSha256: result.receipt.sha256, capabilityAnalysis, textAnalysis, dictionaryVersion: TEXT_DICTIONARY_VERSION, results, evidenceStore,
    limitations: ['cache_reuse_disabled_until_completed_results_include_reusable_evidence', 'tool_coverage_is_partial_without_per_file_accounting'], get budget() { return budget.snapshot(); }, get activity() { return budget.activity.snapshot(); }, validatedFiles: files, runAdditionalInspector };
}
