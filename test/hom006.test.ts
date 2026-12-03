import { strict as assert } from 'node:assert';
import { createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto';
import { mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { consolidateOpinion, isHom005Opinion } from '../src/hom005.js';
import { createEd25519Signer, emitOpinionPackage, finalizeExternallySignedOpinionPackage, prepareUnsignedOpinionPackage, verifyOpinionPackage, writeOpinionPackageAtomically, type OpinionKeyLookup } from '../src/hom006.js';
import { ingest } from '../src/ingest.js';
import { readZip } from '../src/zip.js';

const fixedTime = '2026-12-03T12:00:00.000Z';
const seed = Buffer.from('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60', 'hex');
const privateKey = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]), format: 'der', type: 'pkcs8' });
const publicKey = createPublicKey(privateKey);

async function setup() {
  const directory = await mkdtemp(join(tmpdir(), 'covil-hom006-'));
  const bytes = await readFile('test/controls/vlgs/CTRL-009.vlg');
  const ingestion = await ingest([bytes], directory, { lookup: async () => ({ status: 'found', state: 'active', subjectId: 'subject:synthetic-developer', publicKey }) });
  assert.equal(ingestion.status, 'ready');
  const opinionInput = { inspectionId: 'hom006-ctrl009', ingestion, generatedAt: fixedTime };
  const opinion = consolidateOpinion(opinionInput);
  assert.equal(isHom005Opinion(opinion), true);
  assert.equal(opinion.verdict, 'undetermined');
  return { directory, bytes, opinion, ingestion, opinionInput };
}

const lookup = (overrides: Partial<Extract<OpinionKeyLookup, { status: 'found' }>> = {}) => async (): Promise<OpinionKeyLookup> => ({
  status: 'found', publicKey, subjectId: 'subject:inspect-test', keyState: 'active', source: 'online_ca', ...overrides,
});

test('emits an immutable CTRL-009 undetermined SDP, signs exact inventory bytes and verifies it independently', async () => {
  const f = await setup();
  try {
    const signer = createEd25519Signer(privateKey);
    const emitted = await emitOpinionPackage(f.opinion, signer, { issuerId: 'subject:inspect-test', emittedAt: fixedTime });
    const files = await readZip(emitted.bytes);
    assert.deepEqual([...files.keys()].sort(), ['integrity.json', 'report.json', 'sdp.json', 'signature.json']);
    assert.equal(JSON.parse(files.get('report.json')!.toString()).verdict, 'undetermined');
    const inventory = files.get('integrity.json')!;
    const signature = JSON.parse(files.get('signature.json')!.toString()).signature as string;
    assert.equal(verify(null, Buffer.concat([Buffer.from('SDP-INTEGRITY-v1\n'), inventory]), publicKey, Buffer.from(signature, 'base64url')), true);
    const checked = await verifyOpinionPackage(emitted.bytes, { resolveKey: lookup({}) , originalObject: f.bytes });
    assert.equal(checked.packageIntegrity, 'valid');
    assert.equal(checked.signature, 'valid');
    assert.equal(checked.verdict, 'undetermined');
    assert.equal(checked.originalObjectBinding, 'matched');
    assert.equal(checked.identity, 'matched');
    assert.equal(checked.institutionalAuthority, 'not_verifiable_with_current_ca_contract');
    assert.equal(checked.objectSha256, emitted.hashes.objectSha256);
    assert.equal(checked.reportSha256, emitted.hashes.reportSha256);
    assert.equal(checked.inventorySha256, emitted.hashes.inventorySha256);
    assert.equal(checked.packageSha256, emitted.hashes.packageSha256);
    assert.deepEqual(JSON.parse(files.get('report.json')!.toString()), f.opinion);
  } finally { await rm(f.directory, { recursive: true, force: true }); }
});

test('emits rejected opinions without changing the HOM-005 verdict', async () => {
  const f = await setup();
  try {
    const rejected = consolidateOpinion({ inspectionId: 'hom006-ctrl009-rejected', ingestion: { ...f.ingestion, status: 'rejected', reason: 'invalid_sdp' }, generatedAt: fixedTime });
    const emitted = await emitOpinionPackage(rejected, createEd25519Signer(privateKey), { issuerId: 'subject:inspect-test', emittedAt: fixedTime });
    const checked = await verifyOpinionPackage(emitted.bytes, { resolveKey: lookup({ keyState: 'revoked' }) });
    assert.equal(checked.packageIntegrity, 'valid');
    assert.equal(checked.verdict, 'rejected');
    assert.equal(checked.keyState, 'revoked');
  } finally { await rm(f.directory, { recursive: true, force: true }); }
});

test('supports an external Wallet-compatible signature without exporting its private key', async () => {
  const f = await setup();
  try {
    const prepared = prepareUnsignedOpinionPackage(f.opinion, publicKey, { issuerId: 'subject:inspect-test', emittedAt: fixedTime });
    const unsignedFiles = await readZip(prepared.bytes);
    assert.equal(unsignedFiles.has('signature.json'), false);
    const signature = { sdpVersion: '0.1', algorithm: 'Ed25519', keyId: prepared.keyId, signature: sign(null, prepared.messageToSign, privateKey).toString('base64url') };
    const signedFiles = new Map(unsignedFiles); signedFiles.set('signature.json', Buffer.from(`${JSON.stringify(signature)}\n`));
    const finalized = await finalizeExternallySignedOpinionPackage(prepared.bytes, testZip(signedFiles), publicKey);
    assert.equal(finalized.hashes.reportSha256, prepared.hashes.reportSha256);
    assert.equal((await verifyOpinionPackage(finalized.bytes, { resolveKey: lookup() })).signature, 'valid');
    const altered = new Map(signedFiles); altered.set('report.json', Buffer.from('changed'));
    await assert.rejects(finalizeExternallySignedOpinionPackage(prepared.bytes, testZip(altered), publicKey), /external_signer_changed_or_incomplete_package/);
  } finally { await rm(f.directory, { recursive: true, force: true }); }
});

test('blocks malformed opinions, package secrets, and a signer whose signature is invalid', async () => {
  const f = await setup();
  try {
    const signer = createEd25519Signer(privateKey);
    await assert.rejects(emitOpinionPackage({ ...f.opinion, verdict: 'safe' } as never, signer, { issuerId: 'subject:inspect-test', emittedAt: fixedTime }), /invalid_hom005_schema/);
    await assert.rejects(emitOpinionPackage(f.opinion, signer,
      { issuerId: 'subject:inspect-test', emittedAt: fixedTime, protectedValues: [f.opinion.objectSha256!] }), /protected_package_value_in_payload/);
    await assert.rejects(emitOpinionPackage(JSON.parse(JSON.stringify(f.opinion)) as typeof f.opinion, signer,
      { issuerId: 'subject:inspect-test', emittedAt: fixedTime }), /hom005_provenance_not_verified/);
    const persisted = JSON.parse(JSON.stringify(f.opinion)) as typeof f.opinion;
    await emitOpinionPackage(persisted, signer, { issuerId: 'subject:inspect-test', emittedAt: fixedTime, provenanceInput: f.opinionInput });
    await assert.rejects(emitOpinionPackage({ ...persisted, verdict: 'approved' }, signer,
      { issuerId: 'subject:inspect-test', emittedAt: fixedTime, provenanceInput: f.opinionInput }), /hom005_provenance_not_verified/);
    const invalidSigner = { ...signer, async sign() { return Buffer.alloc(64); } };
    await assert.rejects(emitOpinionPackage(f.opinion, invalidSigner, { issuerId: 'subject:inspect-test', emittedAt: fixedTime }), /signer_returned_invalid_signature/);
    await assert.rejects(emitOpinionPackage(f.opinion, { ...signer, keyId: `ed25519-sha256:${'0'.repeat(64)}` },
      { issuerId: 'subject:inspect-test', emittedAt: fixedTime }), /signer_key_id_mismatch/);
  } finally { await rm(f.directory, { recursive: true, force: true }); }
});

test('independent verifier distinguishes signature, identity, key state, and original-object mismatch', async () => {
  const f = await setup();
  try {
    const emitted = await emitOpinionPackage(f.opinion, createEd25519Signer(privateKey), { issuerId: 'subject:inspect-test', emittedAt: fixedTime });
    const trustIndependent = await verifyOpinionPackage(emitted.bytes, { resolveKey: lookup({ subjectId: 'subject:other', keyState: 'revoked' }), originalObject: f.bytes });
    assert.equal(trustIndependent.packageIntegrity, 'valid');
    assert.equal(trustIndependent.signature, 'valid');
    assert.equal(trustIndependent.identity, 'mismatched');
    assert.equal(trustIndependent.keyState, 'revoked');
    assert.equal(trustIndependent.institutionalAuthority, 'not_verifiable_with_current_ca_contract');
    assert.equal(trustIndependent.verdict, 'undetermined');
    const checked = await verifyOpinionPackage(emitted.bytes, { resolveKey: lookup({ subjectId: 'subject:other', keyState: 'suspended' }), originalObject: Buffer.from('different object') });
    assert.equal(checked.packageIntegrity, 'invalid');
    assert.equal(checked.signature, 'valid');
    assert.equal(checked.identity, 'mismatched');
    assert.equal(checked.keyState, 'suspended');
    assert.equal(checked.originalObjectBinding, 'mismatched');
    assert.equal(checked.institutionalAuthority, 'not_verifiable_with_current_ca_contract');
    const unavailable = await verifyOpinionPackage(emitted.bytes, { resolveKey: async () => ({ status: 'unavailable' }) });
    assert.equal(unavailable.signature, 'unavailable');
    assert.equal(unavailable.keyState, 'unavailable');
    const unknown = await verifyOpinionPackage(emitted.bytes, { resolveKey: async () => ({ status: 'unknown' }) });
    assert.equal(unknown.signature, 'unavailable');
    assert.equal(unknown.keyState, 'unknown');
  } finally { await rm(f.directory, { recursive: true, force: true }); }
});

test('incompatible and fingerprint-mismatched found keys return structured signature failure and preserve trust metadata', async () => {
  const f = await setup();
  try {
    const emitted = await emitOpinionPackage(f.opinion, createEd25519Signer(privateKey), { issuerId: 'subject:inspect-test', emittedAt: fixedTime });
    const rsaKey = generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey;
    const incompatible = await verifyOpinionPackage(emitted.bytes, { resolveKey: lookup({ publicKey: rsaKey }) });
    assert.equal(incompatible.signature, 'invalid');
    assert.equal(incompatible.packageIntegrity, 'invalid');
    assert.equal(incompatible.identity, 'matched');
    assert.equal(incompatible.keyState, 'active');
    assert.ok(incompatible.diagnostics.includes('trusted_public_key_invalid_or_fingerprint_mismatch'));

    const otherEd25519 = generateKeyPairSync('ed25519').publicKey;
    const mismatch = await verifyOpinionPackage(emitted.bytes, { resolveKey: lookup({ publicKey: otherEd25519 }) });
    assert.equal(mismatch.signature, 'invalid');
    assert.equal(mismatch.identity, 'matched');
    assert.equal(mismatch.keyState, 'active');
    assert.ok(mismatch.diagnostics.includes('trusted_public_key_invalid_or_fingerprint_mismatch'));
  } finally { await rm(f.directory, { recursive: true, force: true }); }
});

test('emission privacy gate checks report and manifest paths/secrets while accepting relative labels', async () => {
  const f = await setup();
  try {
    const signer = createEd25519Signer(privateKey);
    for (const issuerName of [
      '/var/lib/covil-inspect/private/token',
      '/Users/operator/Library/Secrets/token',
      'file:///Users/operator/Library/Secrets/token',
      '~/private/token',
      'D:\\Users\\operator\\AppData\\Local\\token',
      'E:/ProgramData/COVIL/credential',
      '\\\\build-host\\share\\private\\token',
    ]) {
      await assert.rejects(emitOpinionPackage(f.opinion, signer, { issuerId: 'subject:inspect-test', issuerName, emittedAt: fixedTime }), /absolute_host_path_in_payload/);
    }
    const syntheticCredential = 'covil_synthetic_credential_NEVER_VALID_92841';
    await assert.rejects(emitOpinionPackage(f.opinion, signer, { issuerId: 'subject:inspect-test', issuerName: syntheticCredential,
      emittedAt: fixedTime, protectedValues: [syntheticCredential] }), /protected_package_value_in_payload/);
    const allowed = await emitOpinionPackage(f.opinion, signer, { issuerId: 'subject:inspect-test', issuerName: 'release/build/source', emittedAt: fixedTime });
    assert.equal((await verifyOpinionPackage(allowed.bytes, { resolveKey: lookup() })).packageIntegrity, 'valid');
  } finally { await rm(f.directory, { recursive: true, force: true }); }
});

test('tampering, missing or additional files fail closed and an output is published once with private mode', async () => {
  const f = await setup();
  const outputDir = await mkdtemp(join(tmpdir(), 'covil-hom006-output-'));
  try {
    const emitted = await emitOpinionPackage(f.opinion, createEd25519Signer(privateKey), { issuerId: 'subject:inspect-test', emittedAt: fixedTime });
    const tampered = Buffer.from(emitted.bytes); tampered[40] = tampered[40]! ^ 1;
    assert.equal((await verifyOpinionPackage(tampered, { resolveKey: lookup() })).packageIntegrity, 'invalid');
    const files = await readZip(emitted.bytes);
    for (const path of ['report.json', 'sdp.json', 'integrity.json']) {
      const changed = new Map(files); const source = Buffer.from(changed.get(path)!); source[0] = source[0]! ^ 1; changed.set(path, source);
      assert.equal((await verifyOpinionPackage(testZip(changed), { resolveKey: lookup() })).packageIntegrity, 'invalid', `${path} alteration`);
    }
    const invalidSignature = new Map(files);
    const signatureEnvelope = JSON.parse(invalidSignature.get('signature.json')!.toString()) as { signature: string };
    signatureEnvelope.signature = `${signatureEnvelope.signature[0] === 'A' ? 'B' : 'A'}${signatureEnvelope.signature.slice(1)}`;
    invalidSignature.set('signature.json', Buffer.from(`${JSON.stringify(signatureEnvelope)}\n`));
    const invalidSignatureResult = await verifyOpinionPackage(testZip(invalidSignature), { resolveKey: lookup() });
    assert.equal(invalidSignatureResult.signature, 'invalid');
    assert.equal(invalidSignatureResult.packageIntegrity, 'invalid');
    const missing = new Map(files); missing.delete('report.json');
    const extra = new Map(files); extra.set('unexpected.txt', Buffer.from('extra'));
    // Rebuild test archives with a separately implemented, STORE-only ZIP encoder.
    assert.equal((await verifyOpinionPackage(testZip(missing), { resolveKey: lookup() })).packageIntegrity, 'invalid');
    assert.equal((await verifyOpinionPackage(testZip(extra), { resolveKey: lookup() })).packageIntegrity, 'invalid');
    const target = join(outputDir, 'opinion.sdp');
    await writeOpinionPackageAtomically(target, emitted.bytes);
    assert.deepEqual(await readFile(target), emitted.bytes);
    assert.equal((await stat(target)).mode & 0o777, 0o600);
    await assert.rejects(writeOpinionPackageAtomically(target, emitted.bytes));
  } finally { await rm(f.directory, { recursive: true, force: true }); await rm(outputDir, { recursive: true, force: true }); }
});

function testZip(files: Map<string, Buffer>): Buffer {
  const locals: Buffer[] = []; const central: Buffer[] = []; let offset = 0;
  const crcTable = (bytes: Buffer) => {
    let crc = 0xffffffff;
    for (const byte of bytes) { crc ^= byte; for (let bit = 0; bit < 8; bit++) crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0); }
    return (crc ^ 0xffffffff) >>> 0;
  };
  for (const [path, data] of files) {
    const name = Buffer.from(path); const crc = crcTable(data); const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50); local.writeUInt16LE(20, 4); local.writeUInt16LE(0x0800, 6); local.writeUInt16LE(33, 12);
    local.writeUInt32LE(crc, 14); local.writeUInt32LE(data.length, 18); local.writeUInt32LE(data.length, 22); local.writeUInt16LE(name.length, 26);
    locals.push(local, name, data);
    const row = Buffer.alloc(46); row.writeUInt32LE(0x02014b50); row.writeUInt16LE(0x0314, 4); row.writeUInt16LE(20, 6); row.writeUInt16LE(0x0800, 8); row.writeUInt16LE(33, 14);
    row.writeUInt32LE(crc, 16); row.writeUInt32LE(data.length, 20); row.writeUInt32LE(data.length, 24); row.writeUInt16LE(name.length, 28); row.writeUInt32LE(offset, 42);
    central.push(row, name); offset += local.length + name.length + data.length;
  }
  const centralBytes = Buffer.concat(central); const end = Buffer.alloc(22); end.writeUInt32LE(0x06054b50); end.writeUInt16LE(files.size, 8); end.writeUInt16LE(files.size, 10);
  end.writeUInt32LE(centralBytes.length, 12); end.writeUInt32LE(offset, 16); return Buffer.concat([...locals, centralBytes, end]);
}
