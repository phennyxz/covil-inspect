import { createHash, createPublicKey, sign as cryptoSign, verify as cryptoVerify, type KeyObject } from 'node:crypto';
import { link, open, unlink } from 'node:fs/promises';
import { basename, dirname, join } from 'node:path';
import CRC32 from 'crc-32';
import { Ajv2020 } from 'ajv/dist/2020.js';
import { createRequire } from 'node:module';
import sdpSchema from './schemas/sdp.schema.json' with { type: 'json' };
import integritySchema from './schemas/integrity.schema.json' with { type: 'json' };
import type { Hom005Opinion, OpinionInput } from './hom005.js';
import { isHom005Opinion, isHom005ProducedOpinion, verifyHom005Provenance } from './hom005.js';
import type { CovilCa } from './covil-ca.js';
import { InvalidSdp, strictJson, validateSdp } from './sdp.js';
import { verifySdpSignature, type SdpSignature } from './signature.js';
import { readZip } from './zip.js';

export const HOM006_PROFILE_ID = 'org.covil.inspect';
export const HOM006_PROFILE_VERSION = '0.1';
export const HOM006_REPORT_PATH = 'report.json';
export const HOM006_MAX_PACKAGE_BYTES = 16 * 1024 * 1024;
const SIGNING_PREFIX = Buffer.from('SDP-INTEGRITY-v1\n', 'ascii');
const PACKAGE_PATHS = ['integrity.json', 'report.json', 'sdp.json', 'signature.json'] as const;

export class InvalidOpinionPackage extends Error {}
export class OpinionPrivacyError extends Error {}

export interface OpinionSigner {
  /** Identifier supplied by the external key custodian; it must match publicKey. */
  keyId: string;
  publicKey: KeyObject;
  /** Signs the exact SDP domain separator plus inventory bytes. Private material remains with the signer. */
  sign(message: Uint8Array): Promise<Uint8Array>;
}

export interface OpinionPackageOptions {
  issuerId: string;
  issuerName?: string;
  emittedAt: string;
  /** Known package secrets supplied by the local privacy gate; never copied to package metadata. */
  protectedValues?: readonly string[];
  maxPackageBytes?: number;
  /** Original HOM-002/003/004 inputs used to deterministically reproduce a persisted opinion. */
  provenanceInput?: OpinionInput;
}

export interface OpinionPackageHashes {
  objectSha256: string;
  reportSha256: string;
  inventorySha256: string;
  packageSha256: string;
}

export interface EmittedOpinionPackage {
  bytes: Buffer;
  hashes: OpinionPackageHashes;
  signature: SdpSignature;
}

export type OpinionKeyLookup =
  | { status: 'found'; publicKey: KeyObject; subjectId: string | null; keyState: 'active' | 'suspended' | 'revoked' | 'not_checked'; source: 'offline_trust_store' | 'online_ca' }
  | { status: 'unknown' | 'unavailable' };

/** Adapts the current CA key lookup. The current public contract has no Inspect-opinion issuer role. */
export function createCaOpinionKeyResolver(ca: Pick<CovilCa, 'lookup'>): (keyId: string) => Promise<OpinionKeyLookup> {
  return async keyId => {
    const result = await ca.lookup(keyId);
    if (result.status !== 'found') return result;
    return { status: 'found', publicKey: result.publicKey, subjectId: result.subjectId, keyState: result.state, source: 'online_ca' };
  };
}

export interface OpinionVerification {
  packageIntegrity: 'valid' | 'invalid';
  diagnostics: string[];
  inspectionId: string | null;
  objectSha256: string | null;
  reportSha256: string | null;
  inventorySha256: string | null;
  packageSha256: string;
  verdict: Hom005Opinion['verdict'] | null;
  signature: 'valid' | 'invalid' | 'unavailable';
  keyId: string | null;
  identity: 'matched' | 'mismatched' | 'not_checked' | 'unavailable';
  keyState: 'active' | 'suspended' | 'revoked' | 'not_checked' | 'unknown' | 'unavailable';
  institutionalAuthority: 'not_verifiable_with_current_ca_contract';
  originalObjectBinding: 'matched' | 'mismatched' | 'not_checked';
  policy: { id: string | null; sha256: string | null };
  emittedAt: string | null;
}

const require = createRequire(import.meta.url);
const addFormats = require('ajv-formats') as typeof import('ajv-formats').default;
const sdpAjv = new Ajv2020({ strict: false, validateFormats: true });
addFormats(sdpAjv);
const validManifest = sdpAjv.compile(sdpSchema);
const validInventory = sdpAjv.compile(integritySchema);

function sha256(bytes: Uint8Array): string { return createHash('sha256').update(bytes).digest('hex'); }
function hashKeyId(publicKey: KeyObject): string {
  if (publicKey.asymmetricKeyType !== 'ed25519') throw new InvalidOpinionPackage('signing_key_not_ed25519');
  const der = publicKey.export({ format: 'der', type: 'spki' });
  const raw = der.subarray(-32);
  if (raw.length !== 32) throw new InvalidOpinionPackage('invalid_signing_public_key');
  return `ed25519-sha256:${sha256(raw)}`;
}
function isCanonicalTime(value: string): boolean { return Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === value; }
function isRecord(value: unknown): value is Record<string, unknown> { return Boolean(value) && typeof value === 'object' && !Array.isArray(value); }
function utf8Compare(a: string, b: string): number { return Buffer.compare(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8')); }

function privacyStrings(value: unknown, output: string[] = []): string[] {
  if (typeof value === 'string') output.push(value);
  else if (Array.isArray(value)) for (const item of value) privacyStrings(item, output);
  else if (isRecord(value)) for (const [key, item] of Object.entries(value)) { output.push(key); privacyStrings(item, output); }
  return output;
}

const absoluteHostPathPatterns = [
  /(?:^|[\s"'=:(])\/(?:home|root|tmp|var|etc|opt|usr|mnt|media|run|private|Users|Volumes|System|Library|Applications|srv|proc|dev|workspace|workspaces|app|data)(?:\/|$)/,
  /(?:^|[\s"'=:(])~[\\/]/,
  /\bfile:\/\/\/(?:home|root|tmp|var|etc|opt|usr|mnt|media|run|private|Users|Volumes|System|Library|Applications|srv|proc|dev)(?:\/|$)/i,
  /(?:^|[\s"'=:(])[A-Za-z]:[\\/](?:[^\\/\s"'<>]+[\\/])*[^\\/\s"'<>]*/,
  /(?:^|[\s"'=:(])\\\\[^\\/\s"'<>]+[\\/][^\\/\s"'<>]+/,
];

function privacyCheck(payloads: readonly unknown[], protectedValues: readonly string[]): void {
  const strings = payloads.flatMap(value => privacyStrings(value));
  const text = payloads.map(value => JSON.stringify(value)).join('\n');
  if (strings.some(value => /-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----/.test(value))) throw new OpinionPrivacyError('private_key_material_in_payload');
  if (strings.some(value => absoluteHostPathPatterns.some(pattern => pattern.test(value)))) throw new OpinionPrivacyError('absolute_host_path_in_payload');
  for (const value of protectedValues) {
    if (typeof value !== 'string' || value.length < 4) throw new OpinionPrivacyError('invalid_protected_value');
    if (text.includes(value)) throw new OpinionPrivacyError('protected_package_value_in_payload');
  }
}

function jsonBytes(value: unknown): Buffer { return Buffer.from(`${JSON.stringify(value)}\n`, 'utf8'); }

function evidenceReferenceCount(value: unknown): number {
  const refs = new Set<string>();
  const visit = (item: unknown): void => {
    if (Array.isArray(item)) { for (const child of item) visit(child); return; }
    if (!isRecord(item)) return;
    for (const [key, child] of Object.entries(item)) {
      if (key === 'evidenceRefs' && Array.isArray(child)) {
        for (const ref of child) if (typeof ref === 'string') refs.add(ref);
      } else visit(child);
    }
  };
  visit(value);
  return refs.size;
}

function crc32(bytes: Uint8Array): number { return CRC32.buf(Buffer.from(bytes)) >>> 0; }

/** Minimal STORE-only ZIP writer for the bounded SDP opinion files. */
function writeZip(files: ReadonlyMap<string, Buffer>, maxBytes: number): Buffer {
  const expectedPaths = files.has('signature.json') ? PACKAGE_PATHS : PACKAGE_PATHS.filter(path => path !== 'signature.json');
  if (files.size !== expectedPaths.length || expectedPaths.some(path => !files.has(path))) throw new InvalidOpinionPackage('unexpected_package_file_set');
  const locals: Buffer[] = [];
  const centrals: Buffer[] = [];
  let offset = 0;
  for (const path of [...files.keys()].sort(utf8Compare)) {
    if (!/^[a-z0-9./-]+$/.test(path) || path.startsWith('/') || path.split('/').some(part => !part || part === '.' || part === '..')) throw new InvalidOpinionPackage('unsafe_output_path');
    const name = Buffer.from(path, 'utf8'); const data = files.get(path)!;
    if (data.length > maxBytes || offset + data.length > maxBytes) throw new InvalidOpinionPackage('package_size_limit');
    const crc = crc32(data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0); local.writeUInt16LE(20, 4); local.writeUInt16LE(0x0800, 6);
    local.writeUInt16LE(0, 8); local.writeUInt16LE(0, 10); local.writeUInt16LE(33, 12);
    local.writeUInt32LE(crc, 14); local.writeUInt32LE(data.length, 18); local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(name.length, 26); local.writeUInt16LE(0, 28);
    locals.push(local, name, data);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0); central.writeUInt16LE(0x0314, 4); central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0x0800, 8); central.writeUInt16LE(0, 10); central.writeUInt16LE(0, 12); central.writeUInt16LE(33, 14);
    central.writeUInt32LE(crc, 16); central.writeUInt32LE(data.length, 20); central.writeUInt32LE(data.length, 24);
    central.writeUInt16LE(name.length, 28); central.writeUInt16LE(0, 30); central.writeUInt16LE(0, 32);
    central.writeUInt16LE(0, 34); central.writeUInt16LE(0, 36); central.writeUInt32LE((0o100600 << 16) >>> 0, 38); central.writeUInt32LE(offset, 42);
    centrals.push(central, name);
    offset += local.length + name.length + data.length;
  }
  const centralBytes = Buffer.concat(centrals);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(0, 4); end.writeUInt16LE(0, 6);
  end.writeUInt16LE(files.size, 8); end.writeUInt16LE(files.size, 10); end.writeUInt32LE(centralBytes.length, 12);
  end.writeUInt32LE(offset, 16); end.writeUInt16LE(0, 20);
  const result = Buffer.concat([...locals, centralBytes, end]);
  if (result.length > maxBytes) throw new InvalidOpinionPackage('package_size_limit');
  return result;
}

/** Creates a short-lived in-memory adapter around a key held by an external custodian. */
export function createEd25519Signer(privateKey: KeyObject, publicKey = createPublicKey(privateKey)): OpinionSigner {
  const keyId = hashKeyId(publicKey);
  return { keyId, publicKey, async sign(message) { return cryptoSign(null, Buffer.from(message), privateKey); } };
}

export interface UnsignedOpinionPackage {
  bytes: Buffer;
  /** Exact UTF-8 bytes an external signer (including a compatible Wallet flow) must sign. */
  messageToSign: Buffer;
  keyId: string;
  hashes: Omit<OpinionPackageHashes, 'packageSha256'>;
}

function validateEmissionInput(opinion: Hom005Opinion, options: OpinionPackageOptions): void {
  if (!isHom005Opinion(opinion)) throw new InvalidOpinionPackage('invalid_hom005_schema');
  if (!isHom005ProducedOpinion(opinion) && (!options.provenanceInput || !verifyHom005Provenance(opinion, options.provenanceInput))) throw new InvalidOpinionPackage('hom005_provenance_not_verified');
  if (opinion.objectSha256 === null || !/^[a-f0-9]{64}$/.test(opinion.objectSha256)) throw new InvalidOpinionPackage('object_hash_unavailable');
  if (!/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/.test(options.issuerId) || !options.issuerName?.trim() && options.issuerName !== undefined || !isCanonicalTime(options.emittedAt)) throw new InvalidOpinionPackage('invalid_issuer_metadata');
}

function createUnsignedParts(opinion: Hom005Opinion, keyId: string, options: OpinionPackageOptions) {
  validateEmissionInput(opinion, options);
  const reportBytes = jsonBytes(opinion);
  const manifest = {
    sdpVersion: '0.1', id: 'org.covil.inspect.opinion', name: 'COVIL Inspect — Parecer', version: '1.1.0',
    kind: 'inspection-report', purpose: 'Parecer automatizado HOM-005 emitido pelo COVIL Inspect; não autoriza distribuição.',
    description: 'Pacote de parecer assinado conforme SDP Core 0.1 e perfil org.covil.inspect/0.1.',
    creator: { id: options.issuerId, name: options.issuerName ?? 'COVIL Inspect', keyId },
    profiles: [{ id: HOM006_PROFILE_ID, version: HOM006_PROFILE_VERSION, config: { hom005SchemaVersion: opinion.schemaVersion, policyId: opinion.policy.id, policySha256: opinion.policy.sha256, evidenceMode: 'references_only_no_payloads' } }],
    metadata: { inspectionId: opinion.inspectionId, objectSha256: opinion.objectSha256, reportSha256: sha256(reportBytes), policyId: opinion.policy.id, policySha256: opinion.policy.sha256, emittedAt: options.emittedAt,
      evidenceDisclosure: { includedCount: 0, referencedCount: evidenceReferenceCount(opinion), packageResolution: 'not_included' } },
  };
  if (!validManifest(manifest)) throw new InvalidOpinionPackage('invalid_sdp_manifest');
  const manifestBytes = jsonBytes(manifest);
  const inventory = { sdpVersion: '0.1', algorithm: 'sha256', files: [
    { path: 'report.json', size: reportBytes.length, sha256: sha256(reportBytes) },
    { path: 'sdp.json', size: manifestBytes.length, sha256: sha256(manifestBytes) },
  ] };
  if (!validInventory(inventory)) throw new InvalidOpinionPackage('invalid_sdp_inventory');
  const inventoryBytes = jsonBytes(inventory);
  privacyCheck([opinion, manifest, inventory], options.protectedValues ?? []);
  const files = new Map<string, Buffer>([['sdp.json', manifestBytes], ['integrity.json', inventoryBytes], ['report.json', reportBytes]]);
  const bytes = writeZip(files, options.maxPackageBytes ?? HOM006_MAX_PACKAGE_BYTES);
  return { files, bytes, reportBytes, reportSnapshot: reportBytes.toString('hex'), inventoryBytes, messageToSign: Buffer.concat([SIGNING_PREFIX, inventoryBytes]) };
}

/** Builds a valid unsigned package for an external Wallet/custodian to sign without exporting its key. */
export function prepareUnsignedOpinionPackage(opinion: Hom005Opinion, publicKey: KeyObject, options: OpinionPackageOptions): UnsignedOpinionPackage {
  const keyId = hashKeyId(publicKey);
  const parts = createUnsignedParts(opinion, keyId, options);
  return { bytes: parts.bytes, messageToSign: parts.messageToSign, keyId,
    hashes: { objectSha256: opinion.objectSha256!, reportSha256: sha256(parts.reportBytes), inventorySha256: sha256(parts.inventoryBytes) } };
}

/** Accepts a package signed externally, requiring its inventoried content to be byte-identical to the prepared request. */
export async function finalizeExternallySignedOpinionPackage(unsignedBytes: Buffer, signedBytes: Buffer, publicKey: KeyObject): Promise<EmittedOpinionPackage> {
  const expectedKeyId = hashKeyId(publicKey);
  let unsignedFiles: Map<string, Buffer>;
  let signedFiles: Map<string, Buffer>;
  try {
    unsignedFiles = await readZip(unsignedBytes, { maxFiles: 3, maxUncompressed: HOM006_MAX_PACKAGE_BYTES, maxRatio: 100 });
    signedFiles = await readZip(signedBytes, { maxFiles: 4, maxUncompressed: HOM006_MAX_PACKAGE_BYTES, maxRatio: 100 });
  } catch { throw new InvalidOpinionPackage('external_signature_package_invalid_zip'); }
  if (unsignedFiles.size !== 3 || unsignedFiles.has('signature.json') || signedFiles.size !== 4 || PACKAGE_PATHS.some(path => !signedFiles.has(path)) ||
      ['sdp.json', 'integrity.json', 'report.json'].some(path => !unsignedFiles.has(path) || !unsignedFiles.get(path)!.equals(signedFiles.get(path)!))) {
    throw new InvalidOpinionPackage('external_signer_changed_or_incomplete_package');
  }
  const checked = await verifyOpinionPackage(signedBytes, { resolveKey: async keyId => keyId === expectedKeyId
    ? { status: 'found', publicKey, subjectId: null, keyState: 'not_checked', source: 'offline_trust_store' }
    : { status: 'unknown' } });
  if (checked.packageIntegrity !== 'valid' || checked.signature !== 'valid' || checked.keyId !== expectedKeyId) throw new InvalidOpinionPackage('external_signature_verification_failed');
  return { bytes: signedBytes, hashes: { objectSha256: checked.objectSha256!, reportSha256: checked.reportSha256!, inventorySha256: checked.inventorySha256!, packageSha256: checked.packageSha256 },
    signature: JSON.parse(signedFiles.get('signature.json')!.toString('utf8')) as SdpSignature };
}

export async function emitOpinionPackage(opinion: Hom005Opinion, signer: OpinionSigner, options: OpinionPackageOptions): Promise<EmittedOpinionPackage> {
  const actualKeyId = hashKeyId(signer.publicKey);
  if (signer.keyId !== actualKeyId) throw new InvalidOpinionPackage('signer_key_id_mismatch');
  const parts = createUnsignedParts(opinion, signer.keyId, options);
  const rawSignature = Buffer.from(await signer.sign(parts.messageToSign));
  if (Buffer.byteLength(JSON.stringify(opinion)) !== parts.reportBytes.length - 1 || parts.reportBytes.toString('hex') !== parts.reportSnapshot) throw new InvalidOpinionPackage('opinion_changed_during_signing');
  if (rawSignature.length !== 64 || !cryptoVerify(null, parts.messageToSign, signer.publicKey, rawSignature)) throw new InvalidOpinionPackage('signer_returned_invalid_signature');
  const signature: SdpSignature = { sdpVersion: '0.1', algorithm: 'Ed25519', keyId: signer.keyId, signature: rawSignature.toString('base64url') };
  const signatureBytes = jsonBytes(signature);
  const packageFiles = new Map(parts.files); packageFiles.set('signature.json', signatureBytes);
  const bytes = writeZip(packageFiles, options.maxPackageBytes ?? HOM006_MAX_PACKAGE_BYTES);
  const verified = await verifyOpinionPackage(bytes, { resolveKey: async keyId => keyId === signer.keyId ? { status: 'found', publicKey: signer.publicKey, subjectId: options.issuerId, keyState: 'not_checked', source: 'offline_trust_store' } : { status: 'unknown' } });
  if (verified.packageIntegrity !== 'valid' || verified.signature !== 'valid') throw new InvalidOpinionPackage('emitted_package_self_verification_failed');
  return { bytes, hashes: { objectSha256: opinion.objectSha256!, reportSha256: sha256(parts.reportBytes), inventorySha256: sha256(parts.inventoryBytes), packageSha256: sha256(bytes) }, signature };
}

export interface VerifyOpinionPackageOptions {
  /** Must resolve only from an explicitly configured trust source, never from package-supplied keys. */
  resolveKey(keyId: string): Promise<OpinionKeyLookup>;
  originalObject?: Uint8Array;
}

function verificationFailure(diagnostics: string[], packageSha256: string): OpinionVerification {
  return { packageIntegrity: 'invalid', diagnostics, inspectionId: null, objectSha256: null, reportSha256: null, inventorySha256: null, packageSha256,
    verdict: null, signature: 'unavailable', keyId: null, identity: 'unavailable', keyState: 'unavailable',
    institutionalAuthority: 'not_verifiable_with_current_ca_contract', originalObjectBinding: 'not_checked', policy: { id: null, sha256: null }, emittedAt: null };
}

/** Verifies the package and exposes identity/state/authority as separate, non-interchangeable results. */
export async function verifyOpinionPackage(bytes: Buffer, options: VerifyOpinionPackageOptions): Promise<OpinionVerification> {
  const packageHash = sha256(bytes); const diagnostics: string[] = [];
  if (bytes.length > HOM006_MAX_PACKAGE_BYTES) return verificationFailure(['package_size_limit'], packageHash);
  let files: Map<string, Buffer>;
  try { files = await readZip(bytes, { maxFiles: 4, maxUncompressed: HOM006_MAX_PACKAGE_BYTES, maxRatio: 100 }); }
  catch { return verificationFailure(['invalid_zip_or_resource_limit'], packageHash); }
  if (files.size !== 4 || PACKAGE_PATHS.some(path => !files.has(path))) return verificationFailure(['unexpected_package_file_set'], packageHash);
  let parsed;
  try { parsed = validateSdp(files); } catch (error) { return verificationFailure([error instanceof InvalidSdp ? 'sdp_integrity_validation_failed' : 'sdp_validation_failed'], packageHash); }
  if (!parsed.signature) return verificationFailure(['signature_missing'], packageHash);
  const manifest = parsed.manifest as unknown as Record<string, unknown>;
  const profileRows = manifest.profiles;
  const profiles = Array.isArray(profileRows) ? profileRows.filter(row => isRecord(row) && row.id === HOM006_PROFILE_ID && row.version === HOM006_PROFILE_VERSION) : [];
  const profile = profiles[0];
  if (!profile || !isRecord(manifest.metadata)) return verificationFailure(['opinion_profile_missing'], packageHash);
  const reportBytes = files.get(HOM006_REPORT_PATH)!;
  let opinion: unknown;
  try { opinion = strictJson(reportBytes); } catch { return verificationFailure(['report_json_invalid'], packageHash); }
  if (!isHom005Opinion(opinion) || opinion.objectSha256 === null || !/^[a-f0-9]{64}$/.test(opinion.objectSha256)) return verificationFailure(['hom005_schema_or_object_binding_invalid'], packageHash);
  const typedOpinion = opinion as Hom005Opinion;
  const metadata = manifest.metadata as Record<string, unknown>;
  const creator = isRecord(manifest.creator) ? manifest.creator : {};
  const inventoryHash = sha256(parsed.inventoryBytes);
  const reportHash = sha256(reportBytes);
  const expectedMetadataKeys = ['emittedAt', 'evidenceDisclosure', 'inspectionId', 'objectSha256', 'policyId', 'policySha256', 'reportSha256'].sort();
  const disclosure = isRecord(metadata.evidenceDisclosure) ? metadata.evidenceDisclosure : {};
  const metaValid = Object.keys(metadata).sort().join('\n') === expectedMetadataKeys.join('\n') && metadata.inspectionId === typedOpinion.inspectionId && metadata.objectSha256 === typedOpinion.objectSha256 &&
    metadata.reportSha256 === reportHash && metadata.policyId === typedOpinion.policy.id && metadata.policySha256 === typedOpinion.policy.sha256 &&
    Object.keys(disclosure).sort().join('\n') === ['includedCount', 'packageResolution', 'referencedCount'].sort().join('\n') && disclosure.includedCount === 0 &&
    disclosure.referencedCount === evidenceReferenceCount(typedOpinion) && disclosure.packageResolution === 'not_included' &&
    typeof metadata.emittedAt === 'string' && isCanonicalTime(metadata.emittedAt) && creator.keyId === parsed.signature.keyId && typeof creator.id === 'string' && creator.id.length > 0 &&
    manifest.id === 'org.covil.inspect.opinion' && manifest.version === '1.1.0' && manifest.kind === 'inspection-report' && profiles.length === 1;
  const config = isRecord(profile) && isRecord(profile.config) ? profile.config : {};
  const configKeys = ['evidenceMode', 'hom005SchemaVersion', 'policyId', 'policySha256'].sort();
  const profileValid = Object.keys(config).sort().join('\n') === configKeys.join('\n') && config.hom005SchemaVersion === typedOpinion.schemaVersion && config.policyId === typedOpinion.policy.id && config.policySha256 === typedOpinion.policy.sha256 && config.evidenceMode === 'references_only_no_payloads';
  if (!metaValid || !profileValid) diagnostics.push('manifest_report_binding_mismatch');
  let lookup: OpinionKeyLookup;
  try { lookup = await options.resolveKey(parsed.signature.keyId); } catch { lookup = { status: 'unavailable' }; }
  let signature: OpinionVerification['signature'] = 'unavailable';
  let identity: OpinionVerification['identity'] = 'unavailable';
  const keyState: OpinionVerification['keyState'] = lookup.status === 'found' ? lookup.keyState : lookup.status;
  if (lookup.status === 'found') {
    signature = 'invalid';
    let keyFingerprintMatches = false;
    try { keyFingerprintMatches = hashKeyId(lookup.publicKey) === parsed.signature.keyId; } catch { /* malformed or incompatible trust material */ }
    if (!keyFingerprintMatches) diagnostics.push('trusted_public_key_invalid_or_fingerprint_mismatch');
    else {
      try { signature = verifySdpSignature(parsed.inventoryBytes, parsed.signature, lookup.publicKey) ? 'valid' : 'invalid'; }
      catch { signature = 'invalid'; }
      if (signature === 'invalid') diagnostics.push('signature_invalid');
    }
    identity = lookup.subjectId === null ? 'not_checked' : lookup.subjectId === creator.id ? 'matched' : 'mismatched';
  }
  const objectBinding = options.originalObject === undefined ? 'not_checked' : sha256(options.originalObject) === typedOpinion.objectSha256 ? 'matched' : 'mismatched';
  if (signature === 'unavailable') diagnostics.push('trusted_public_key_unavailable');
  else if (signature === 'invalid' && !diagnostics.some(code => code === 'signature_invalid' || code === 'trusted_public_key_invalid_or_fingerprint_mismatch')) diagnostics.push('signature_invalid');
  if (identity === 'mismatched') diagnostics.push('issuer_identity_mismatch');
  if (objectBinding === 'mismatched') diagnostics.push('original_object_hash_mismatch');
  const packageIntegrity = metaValid && profileValid && signature === 'valid' && (objectBinding !== 'mismatched') ? 'valid' : 'invalid';
  if (packageIntegrity === 'invalid' && diagnostics.length === 0) diagnostics.push('package_validation_failed');
  return { packageIntegrity, diagnostics, inspectionId: typedOpinion.inspectionId, objectSha256: typedOpinion.objectSha256,
    reportSha256: reportHash, inventorySha256: inventoryHash, packageSha256: packageHash, verdict: typedOpinion.verdict,
    signature, keyId: parsed.signature.keyId, identity, keyState, institutionalAuthority: 'not_verifiable_with_current_ca_contract',
    originalObjectBinding: objectBinding, policy: { id: typedOpinion.policy.id, sha256: typedOpinion.policy.sha256 }, emittedAt: metadata.emittedAt as string };
}

/** Publishes once, with mode 0600, no overwrite, fsync and cleanup on failure. */
export async function writeOpinionPackageAtomically(destination: string, bytes: Buffer): Promise<void> {
  if (!destination || basename(destination) === '.' || bytes.length > HOM006_MAX_PACKAGE_BYTES) throw new TypeError('Invalid opinion package destination');
  const directory = dirname(destination); const temporary = join(directory, `.${basename(destination)}.${process.pid}.${createHash('sha256').update(String(Date.now())).digest('hex').slice(0, 12)}.tmp`);
  let handle; let published = false;
  try {
    handle = await open(temporary, 'wx', 0o600);
    await handle.writeFile(bytes); await handle.sync(); await handle.close(); handle = undefined;
    await link(temporary, destination);
    published = true;
    await unlink(temporary);
    const dirHandle = await open(directory, 'r');
    try { await dirHandle.sync(); } finally { await dirHandle.close(); }
  } catch (error) {
    await handle?.close().catch(() => undefined);
    await unlink(temporary).catch(() => undefined);
    if (published) await unlink(destination).catch(() => undefined);
    throw error;
  }
}
