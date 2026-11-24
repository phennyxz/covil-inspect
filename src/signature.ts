import { verify, type KeyObject } from 'node:crypto';

export interface SdpSignature {
  sdpVersion: '0.1';
  algorithm: 'Ed25519';
  keyId: string;
  signature: string;
}

/** Verify the native SDP signature over the exact, unmodified inventory bytes. */
export function verifySdpSignature(inventory: Uint8Array, envelope: SdpSignature, publicKey: KeyObject): boolean {
  if (envelope.sdpVersion !== '0.1' || envelope.algorithm !== 'Ed25519' ||
      !/^ed25519-sha256:[0-9a-f]{64}$/.test(envelope.keyId) ||
      !/^[A-Za-z0-9_-]{86}$/.test(envelope.signature) || publicKey.asymmetricKeyType !== 'ed25519') return false;
  const signature = Buffer.from(envelope.signature, 'base64url');
  if (signature.length !== 64 || signature.toString('base64url') !== envelope.signature) return false;
  return verify(null, Buffer.concat([Buffer.from('SDP-INTEGRITY-v1\n', 'ascii'), inventory]), publicKey, signature);
}
