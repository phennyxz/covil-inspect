import { createHash } from 'node:crypto';
import { CovilCa } from './covil-ca.js';
import { readQuarantine, receive, type Reception } from './receive.js';
import { InvalidSdp, validateSdp } from './sdp.js';
import { verifySdpSignature } from './signature.js';
import { InvalidVlg, validateVlg } from './vlg.js';
import { InvalidZip, readZip, ZipLimit, type ZipLimits, DEFAULT_ZIP_LIMITS } from './zip.js';

export interface IngestionLimits { maxInput: number; zip: ZipLimits }
export const DEFAULT_LIMITS: IngestionLimits = { maxInput: 64 * 1024 * 1024, zip: DEFAULT_ZIP_LIMITS };
export type Stage = 'receive' | 'quarantine' | 'zip' | 'sdp' | 'vlg' | 'signature' | 'ca';
type IngestionOutcome =
  | { status: 'refused'; reason: string; steps: Stage[]; limitations: string[] }
  | { status: 'undetermined'; reason: string; sha256: string; size: number; steps: Stage[]; limitations: string[] }
  | { status: 'rejected' | 'undetermined' | 'ready'; receipt: Extract<Reception, { status: 'received' }>; reason: string; steps: Stage[]; limitations: string[]; evidence?: { inventorySha256: string; keyId: string; subjectId: string; declaredCreatorId: string } };

/** HOM-002 readiness is not a final technical approval. */
async function ingestInternal(input: AsyncIterable<Uint8Array> | Iterable<Uint8Array>, directory: string, ca: Pick<CovilCa, 'lookup'>, limits = DEFAULT_LIMITS): Promise<IngestionOutcome> {
  const steps: Stage[] = ['receive'];
  const receipt = await receive(input, directory, limits.maxInput);
  if (receipt.status === 'refused') return { status: 'refused', reason: receipt.reason, steps, limitations: receipt.cleanupErrors ?? [] };
  if (receipt.status === 'storage_failed') return { status: 'undetermined', reason: receipt.reason, sha256: receipt.sha256, size: receipt.size, steps, limitations: ['quarantine_unavailable', ...(receipt.cleanupErrors ?? [])] };
  let stage: Stage = 'quarantine';
  try {
    steps.push(stage);
    const original = await readQuarantine(directory, receipt, limits.maxInput);
    stage = 'zip'; steps.push(stage);
    const files = await readZip(original, limits.zip);
    stage = 'sdp'; steps.push(stage);
    const sdp = validateSdp(files);
    stage = 'vlg'; steps.push(stage);
    validateVlg(sdp);
    if (!sdp.signature) { steps.push('signature'); return { status: 'rejected', receipt, reason: 'signature_missing', steps, limitations: ['ca_not_checked'] }; }
    stage = 'ca'; steps.push(stage);
    const key = await ca.lookup(sdp.signature.keyId);
    if (key.status !== 'found') return { status: 'undetermined', receipt, reason: key.status === 'unknown' ? 'key_unknown' : 'ca_unavailable', steps, limitations: ['signature_not_verified'] };
    if (key.state !== 'active') return { status: 'rejected', receipt, reason: `key_${key.state}`, steps, limitations: [] };
    const der = key.publicKey.export({ type: 'spki', format: 'der' });
    if (key.publicKey.asymmetricKeyType !== 'ed25519' || der.length !== 44 || !der.subarray(0, 12).equals(Buffer.from('302a300506032b6570032100', 'hex')) ||
        `ed25519-sha256:${createHash('sha256').update(der.subarray(12)).digest('hex')}` !== sdp.signature.keyId) return { status: 'undetermined', receipt, reason: 'ca_key_mismatch', steps, limitations: ['signature_not_verified'] };
    stage = 'signature'; steps.push(stage);
    if (!verifySdpSignature(sdp.inventoryBytes, sdp.signature, key.publicKey)) return { status: 'rejected', receipt, reason: 'signature_invalid', steps, limitations: [] };
    return { status: 'ready', receipt, reason: 'hom002_complete', steps, limitations: ['not_final_approval'], evidence: { inventorySha256: createHash('sha256').update(sdp.inventoryBytes).digest('hex'), keyId: sdp.signature.keyId, subjectId: key.subjectId, declaredCreatorId: sdp.manifest.creator.id } };
  } catch (error) {
    if (error instanceof InvalidZip || error instanceof InvalidSdp || error instanceof InvalidVlg) return { status: 'rejected', receipt, reason: `invalid_${stage}`, steps, limitations: [] };
    return { status: 'undetermined', receipt, reason: error instanceof ZipLimit ? 'analysis_limit' : `operational_${stage}`, steps, limitations: ['mandatory_validation_incomplete'] };
  }
}

export type IngestionResult = IngestionOutcome & { skipped: Stage[] };

export async function ingest(input: AsyncIterable<Uint8Array> | Iterable<Uint8Array>, directory: string, ca: Pick<CovilCa, 'lookup'>, limits = DEFAULT_LIMITS): Promise<IngestionResult> {
  const result = await ingestInternal(input, directory, ca, limits);
  const stages: Stage[] = ['receive', 'quarantine', 'zip', 'sdp', 'vlg', 'ca', 'signature'];
  return { ...result, skipped: stages.filter(stage => !result.steps.includes(stage)) };
}
