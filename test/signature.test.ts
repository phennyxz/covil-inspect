import { strict as assert } from 'node:assert';
import { createPrivateKey, createPublicKey, sign } from 'node:crypto';
import { test } from 'node:test';
import { verifySdpSignature, type SdpSignature } from '../src/signature.js';

test('verifies native SDP signature over exact bytes and does not transform keyId', () => {
  // RFC 8032 test key seed, used exclusively for reproducible tests.
  const seed = Buffer.from('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60', 'hex');
  const key = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]), format: 'der', type: 'pkcs8' });
  const data = Buffer.from('{"files":[]}\n');
  const envelope: SdpSignature = { sdpVersion: '0.1', algorithm: 'Ed25519', keyId: `ed25519-sha256:${'1'.repeat(64)}`, signature: sign(null, Buffer.concat([Buffer.from('SDP-INTEGRITY-v1\n'), data]), key).toString('base64url') };
  assert.equal(verifySdpSignature(data, envelope, createPublicKey(key)), true);
  assert.equal(verifySdpSignature(Buffer.from('{"files":[]}'), envelope, createPublicKey(key)), false);
  assert.equal(verifySdpSignature(data, { ...envelope, signature: 'a'.repeat(86) }, createPublicKey(key)), false);
});
