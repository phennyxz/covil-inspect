import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import { Ajv2020 } from 'ajv/dist/2020.js';
import { parse, visit, type ParseError } from 'jsonc-parser';
import sdpSchema from './schemas/sdp.schema.json' with { type: 'json' };
import integritySchema from './schemas/integrity.schema.json' with { type: 'json' };
import signatureSchema from './schemas/signature.schema.json' with { type: 'json' };
import type { SdpSignature } from './signature.js';

export class InvalidSdp extends Error {}
export interface SdpManifest { creator: { id: string; keyId?: string }; kind: string; profiles?: Array<{ id: string; version: string }> }
interface Inventory { files: Array<{ path: string; size: number; sha256: string }> }
export interface ValidSdp { manifest: SdpManifest; inventoryBytes: Buffer; signature?: SdpSignature; files: Map<string, Buffer> }

// JSON.parse silently accepts duplicate property names, which SDP explicitly forbids.
export function strictJson(bytes: Buffer): unknown {
  if (bytes.length >= 3 && bytes.subarray(0, 3).equals(Buffer.from([0xef, 0xbb, 0xbf]))) throw new InvalidSdp('JSON BOM');
  let text: string;
  try { text = new TextDecoder('utf-8', { fatal: true }).decode(bytes); } catch { throw new InvalidSdp('JSON UTF-8'); }
  const stack: Array<Set<string> | null> = [];
  let duplicate = false;
  visit(text, {
    onObjectBegin: () => { stack.push(new Set()); },
    onObjectProperty: name => { const fields = stack.at(-1); if (fields?.has(name)) duplicate = true; fields?.add(name); },
    onObjectEnd: () => { stack.pop(); },
    onArrayBegin: () => { stack.push(null); },
    onArrayEnd: () => { stack.pop(); },
  }, { disallowComments: true, allowTrailingComma: false });
  const errors: ParseError[] = [];
  const value: unknown = parse(text, errors, { disallowComments: true, allowTrailingComma: false });
  if (duplicate || errors.length) throw new InvalidSdp('Invalid JSON');
  return value;
}

const ajv = new Ajv2020({ strict: false, validateFormats: true });
const addFormats = createRequire(import.meta.url)('ajv-formats') as typeof import('ajv-formats').default;
addFormats(ajv);
const validateManifest = ajv.compile(sdpSchema);
const validateInventory = ajv.compile(integritySchema);
const validateSignature = ajv.compile(signatureSchema);

/** SDP Core validation; independent of the VLG profile and the key provider. */
export function validateSdp(files: Map<string, Buffer>): ValidSdp {
  const manifestBytes = files.get('sdp.json'), inventoryBytes = files.get('integrity.json');
  if (!manifestBytes || !inventoryBytes) throw new InvalidSdp('Missing SDP control file');
  const manifest = strictJson(manifestBytes);
  const inventory = strictJson(inventoryBytes);
  if (!validateManifest(manifest) || !validateInventory(inventory)) throw new InvalidSdp('Invalid SDP schema');
  const entries = (inventory as unknown as Inventory).files;
  const payload = new Set([...files.keys()].filter(name => name !== 'integrity.json' && name !== 'signature.json'));
  let previous: Buffer | undefined;
  for (const entry of entries) {
    const nameBytes = Buffer.from(entry.path, 'utf8');
    if (previous && Buffer.compare(previous, nameBytes) >= 0) throw new InvalidSdp('Inventory order or duplicate');
    previous = nameBytes;
    const content = files.get(entry.path);
    if (!payload.delete(entry.path) || !content || !Number.isSafeInteger(entry.size) || content.length !== entry.size || createHash('sha256').update(content).digest('hex') !== entry.sha256) throw new InvalidSdp('Inventory mismatch');
  }
  if (payload.size) throw new InvalidSdp('Uninventoried files');
  const signatureBytes = files.get('signature.json');
  const typedManifest = manifest as unknown as SdpManifest;
  if (signatureBytes) {
    const signature = strictJson(signatureBytes);
    if (!validateSignature(signature)) throw new InvalidSdp('Invalid signature envelope');
    const typedSignature = signature as unknown as SdpSignature;
    const decoded = Buffer.from(typedSignature.signature, 'base64url');
    if (decoded.length !== 64 || decoded.toString('base64url') !== typedSignature.signature) throw new InvalidSdp('Invalid signature encoding');
    if (typedManifest.creator.keyId !== undefined && typedManifest.creator.keyId !== typedSignature.keyId) throw new InvalidSdp('Creator key mismatch');
    return { manifest: typedManifest, inventoryBytes, signature: typedSignature, files };
  }
  return { manifest: typedManifest, inventoryBytes, files };
}
