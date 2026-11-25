import type { IngestionResult } from '../ingest.js';
import { readQuarantine } from '../receive.js';
import { strictJson, validateSdp } from '../sdp.js';
import { validateVlg } from '../vlg.js';
import { readZip } from '../zip.js';
import { analyzeCapabilities, analyzeText, type LocalAnalysis, TEXT_DICTIONARY_VERSION } from './local-analysis.js';

export interface LocalRound {
  status: 'partial';
  objectSha256: string;
  capabilityAnalysis: LocalAnalysis;
  textAnalysis: LocalAnalysis;
  dictionaryVersion: string;
  limitations: string[];
}

/** Preliminary internal analyses; not the complete HOM-003 inspection round. */
export async function analyzeReadyObject(result: IngestionResult, quarantineDirectory: string): Promise<LocalRound> {
  if (result.status !== 'ready') throw new Error('HOM-002 readiness required');
  const original = await readQuarantine(quarantineDirectory, result.receipt);
  const files = await readZip(original);
  const sdp = validateSdp(files);
  validateVlg(sdp);
  const manifest = strictJson(files.get('manifest.json')!) as { capabilities: { required: string[]; optional: string[] } };
  const declared = new Set([...manifest.capabilities.required, ...manifest.capabilities.optional]);
  return { status: 'partial', objectSha256: result.receipt.sha256, capabilityAnalysis: analyzeCapabilities(files, declared), textAnalysis: analyzeText(files), dictionaryVersion: TEXT_DICTIONARY_VERSION,
    limitations: ['external_inspectors_not_run', 'evidence_consolidation_and_reuse_not_implemented'] };
}
