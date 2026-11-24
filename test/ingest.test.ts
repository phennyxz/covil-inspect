import { strict as assert } from 'node:assert';
import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { deflateRawSync } from 'node:zlib';
import CRC32 from 'crc-32';
import { CovilCa } from '../src/covil-ca.js';
import { ingest } from '../src/ingest.js';
import { readZip } from '../src/zip.js';
import { validateSdp } from '../src/sdp.js';
import { readQuarantine } from '../src/receive.js';

const seed = Buffer.from('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60', 'hex');
const privateKey = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]), format: 'der', type: 'pkcs8' });
const raw = createPublicKey(privateKey).export({ type: 'spki', format: 'der' }).subarray(-32);
const keyId = `ed25519-sha256:${createHash('sha256').update(raw).digest('hex')}`;
const json = (value: unknown) => Buffer.from(JSON.stringify(value));
function buildZip(files: Array<[string, Buffer]>, compress = false): Buffer {
  const local: Buffer[] = [], central: Buffer[] = [];
  let offset = 0;
  for (const [name, data] of files) {
    const n = Buffer.from(name), crc = CRC32.buf(data) >>> 0, encoded = compress ? deflateRawSync(data) : data;
    const l = Buffer.alloc(30); l.writeUInt32LE(0x04034b50); l.writeUInt16LE(20, 4); l.writeUInt16LE(0x800, 6); l.writeUInt16LE(compress ? 8 : 0, 8); l.writeUInt32LE(crc, 14); l.writeUInt32LE(encoded.length, 18); l.writeUInt32LE(data.length, 22); l.writeUInt16LE(n.length, 26);
    const c = Buffer.alloc(46); c.writeUInt32LE(0x02014b50); c.writeUInt16LE(0x0314, 4); c.writeUInt16LE(20, 6); c.writeUInt16LE(0x800, 8); c.writeUInt16LE(compress ? 8 : 0, 10); c.writeUInt32LE(crc, 16); c.writeUInt32LE(encoded.length, 20); c.writeUInt32LE(data.length, 24); c.writeUInt16LE(n.length, 28); c.writeUInt32LE((0o100600 << 16) >>> 0, 38); c.writeUInt32LE(offset, 42);
    local.push(l, n, encoded); central.push(c, n); offset += l.length + n.length + encoded.length;
  }
  const cd = Buffer.concat(central), e = Buffer.alloc(22); e.writeUInt32LE(0x06054b50); e.writeUInt16LE(files.length, 8); e.writeUInt16LE(files.length, 10); e.writeUInt32LE(cd.length, 12); e.writeUInt32LE(offset, 16);
  return Buffer.concat([...local, cd, e]);
}
function fixture(options: { generic?: boolean; invalidVlg?: boolean; mutate?: (files: Map<string, Buffer>) => void } = {}): Buffer {
  const files = new Map<string, Buffer>();
  files.set('sdp.json', json({ sdpVersion: '0.1', id: 'org.example.game', name: 'Example', version: '1.0.0', kind: options.generic ? 'document' : 'game', purpose: 'Test fixture', creator: { id: 'subject:test', name: 'Test', keyId }, profiles: options.generic ? [] : [{ id: 'org.covil.runtime', version: '0.1', config: {} }] }));
  if (!options.generic) {
    files.set('manifest.json', json({ schemaVersion: '0.1', id: 'org.example.game', name: 'Example', version: '1.0.0', entry: options.invalidVlg ? 'missing.html' : 'index.html', runtime: 'web', display: { mode: 'emulator', orientation: 'portrait', aspectRatio: '4:3' }, input: { actions: [] }, capabilities: { required: [], optional: [] } }));
    files.set('index.html', Buffer.from('<!doctype html>'));
  }
  const entries = [...files].sort(([a], [b]) => Buffer.compare(Buffer.from(a), Buffer.from(b))).map(([path, contents]) => ({ path, size: contents.length, sha256: createHash('sha256').update(contents).digest('hex') }));
  const integrity = json({ sdpVersion: '0.1', algorithm: 'sha256', files: entries });
  files.set('integrity.json', integrity);
  const signature = sign(null, Buffer.concat([Buffer.from('SDP-INTEGRITY-v1\n'), integrity]), privateKey).toString('base64url');
  files.set('signature.json', json({ sdpVersion: '0.1', algorithm: 'Ed25519', keyId, signature }));
  options.mutate?.(files);
  return buildZip([...files]);
}
function ca(state = 'active'): CovilCa {
  const at = '2026-01-01T00:00:00.000Z';
  const history = [{ revision: 1, state: 'active', at }];
  if (state !== 'active') history.push({ revision: 2, state, at });
  return new CovilCa(new URL('https://ca.example'), 1000, 0, async () => Response.json({ schemaVersion: '1', identity: { id: 'subject:test', kind: 'individual', verification: 'not-document-verified' }, key: { id: keyId, algorithm: 'Ed25519', publicKey: raw.toString('base64url'), state, revision: history.length }, binding: { subjectId: 'subject:test', proofMethod: 'ed25519-challenge', provedAt: at }, history }));
}

test('generic SDP validates independently of VLG and CA', async () => {
  assert.equal(validateSdp(await readZip(fixture({ generic: true }))).manifest.kind, 'document');
});

test('ZIP rejects traversal, collisions, unsafe entries and malformed structures', async () => {
  for (const files of [
    [['../evil', Buffer.from('x')]],
    [['a', Buffer.from('x')], ['A', Buffer.from('y')]],
    [['a', Buffer.from('x')], ['a/b', Buffer.from('y')]],
  ] as Array<Array<[string, Buffer]>>) await assert.rejects(readZip(buildZip(files)));
  await assert.rejects(readZip(Buffer.from('not zip')));
  const zip = buildZip([['file', Buffer.from('x')]]);
  const central = zip.indexOf(Buffer.from('504b0102', 'hex'));
  zip.writeUInt32LE((0o120777 << 16) >>> 0, central + 38);
  await assert.rejects(readZip(zip));
  const encrypted = buildZip([['file', Buffer.from('x')]]);
  const encryptedCentral = encrypted.indexOf(Buffer.from('504b0102', 'hex'));
  encrypted.writeUInt16LE(0x801, 6);
  encrypted.writeUInt16LE(0x801, encryptedCentral + 8);
  await assert.rejects(readZip(encrypted));
  const mismatched = buildZip([['file', Buffer.from('x')]]);
  mismatched[30] = 0x7a;
  await assert.rejects(readZip(mismatched));
  const corrupt = buildZip([['file', Buffer.from('x')]]);
  corrupt[34] = 0x79;
  await assert.rejects(readZip(corrupt));
});

test('ZIP limits apply to count, expanded bytes and ratio', async () => {
  const two = buildZip([['a', Buffer.from('x')], ['b', Buffer.from('y')]]);
  const compressed = buildZip([['a', Buffer.from('content')]], true);
  assert.equal((await readZip(compressed)).get('a')?.toString(), 'content');
  await assert.rejects(readZip(two, { maxFiles: 1, maxUncompressed: 100, maxRatio: 100 }), { name: 'Error', message: 'file count' });
  await assert.rejects(readZip(two, { maxFiles: 10, maxUncompressed: 1, maxRatio: 100 }));
  const bomb = buildZip([['a', Buffer.alloc(10000)]], true);
  await assert.rejects(readZip(bomb, { maxFiles: 10, maxUncompressed: 20000, maxRatio: 2 }));
});

test('ZIP rejects unaccounted bytes before local records and before central directory', async () => {
  const original = buildZip([['a', Buffer.from('x')]]);
  const cd = original.readUInt32LE(original.length - 6);
  const prefix = Buffer.concat([Buffer.from('x'), original]);
  prefix.writeUInt32LE(cd + 1, prefix.length - 6);
  prefix.writeUInt32LE(1, cd + 1 + 42);
  await assert.rejects(readZip(prefix), /unaccounted ZIP data/);
  const gap = Buffer.concat([original.subarray(0, cd), Buffer.from('x'), original.subarray(cd)]);
  gap.writeUInt32LE(cd + 1, gap.length - 6);
  await assert.rejects(readZip(gap), /unaccounted ZIP data/);
});

test('incomplete or invalid validation never yields ready', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'inspect-'));
  try {
    assert.equal((await ingest([fixture({ invalidVlg: true })], dir, ca())).status, 'rejected');
    assert.equal((await ingest([fixture({ mutate: files => files.delete('integrity.json') })], dir, ca())).status, 'rejected');
    assert.equal((await ingest([fixture({ mutate: files => files.delete('index.html') })], dir, ca())).status, 'rejected');
    assert.equal((await ingest([fixture({ mutate: files => files.set('sdp.json', Buffer.from('{"sdpVersion":"0.1","sdpVersion":"0.1"}')) })], dir, ca())).status, 'rejected');
    assert.equal((await ingest([fixture({ mutate: files => files.set('extra', Buffer.from('x')) })], dir, ca())).status, 'rejected');
    assert.equal((await ingest([fixture({ mutate: files => files.delete('signature.json') })], dir, ca())).status, 'rejected');
    assert.equal((await ingest([fixture()], dir, ca('revoked'))).status, 'rejected');
    const unavailable = await ingest([fixture()], dir, { lookup: async () => ({ status: 'unavailable' }) });
    assert.equal(unavailable.status, 'undetermined');
    assert.ok(unavailable.skipped.includes('signature'));
    assert.equal((await ingest([fixture()], dir, { lookup: async () => ({ status: 'unknown' }) })).status, 'undetermined');
    const wrongKey = createPublicKey(createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.alloc(32, 7)]), format: 'der', type: 'pkcs8' }));
    assert.equal((await ingest([fixture()], dir, { lookup: async () => ({ status: 'found', state: 'active', subjectId: 'subject:test', publicKey: wrongKey }) })).status, 'undetermined');
    const alteredInventory = fixture({ mutate: files => files.set('integrity.json', Buffer.concat([files.get('integrity.json')!, Buffer.from('\n')])) });
    const altered = await ingest([alteredInventory], dir, ca());
    assert.equal(altered.status, 'rejected');
    assert.equal(altered.reason, 'signature_invalid');
    assert.equal((await ingest([Buffer.alloc(20)], dir, ca(), { maxInput: 10, zip: { maxFiles: 10, maxUncompressed: 100, maxRatio: 100 } })).status, 'refused');
    assert.equal((await ingest([fixture()], dir, ca(), { maxInput: 100000, zip: { maxFiles: 1, maxUncompressed: 100000, maxRatio: 100 } })).status, 'undetermined');
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('signed VLG passes complete ingestion and original bytes remain in quarantine', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'inspect-'));
  try {
    const bytes = fixture();
    const result = await ingest([bytes], dir, ca());
    assert.equal(result.status, 'ready', JSON.stringify(result));
    if (result.status === 'ready') {
      assert.equal(result.receipt.sha256, createHash('sha256').update(bytes).digest('hex'));
      assert.deepEqual(await readQuarantine(dir, result.receipt), bytes);
      assert.equal(result.evidence?.keyId, keyId);
      assert.deepEqual(result.skipped, []);
    }
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('rejects altered payload and signature and suspended keys', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'inspect-'));
  try {
    const payload = fixture({ mutate: files => files.set('index.html', Buffer.from('changed')) });
    assert.equal((await ingest([payload], dir, ca())).status, 'rejected');
    const signature = fixture({ mutate: files => { const value = JSON.parse(files.get('signature.json')!.toString()) as { signature: string }; value.signature = 'A'.repeat(86); files.set('signature.json', json(value)); } });
    assert.equal((await ingest([signature], dir, ca())).status, 'rejected');
    assert.equal((await ingest([fixture()], dir, ca('suspended'))).status, 'rejected');
  } finally { await rm(dir, { recursive: true, force: true }); }
});
