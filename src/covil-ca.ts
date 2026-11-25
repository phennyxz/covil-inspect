import { createHash, createPublicKey, type KeyObject } from 'node:crypto';

export type KeyLookup =
  | { status: 'found'; state: 'active' | 'suspended' | 'revoked'; publicKey: KeyObject; subjectId: string }
  | { status: 'unknown' | 'unavailable' };

const keyIdPattern = /^ed25519-sha256:[0-9a-f]{64}$/;
const asObject = (x: unknown): Record<string, unknown> | undefined => x !== null && typeof x === 'object' && !Array.isArray(x) ? x as Record<string, unknown> : undefined;
function validHistory(history: unknown, revision: unknown, state: unknown, provedAt: unknown): boolean {
  if (!Array.isArray(history) || history.length < 1 || history.length > 3 || revision !== history.length || typeof provedAt !== 'string') return false;
  let previousState = '', previousTime = '';
  for (let index = 0; index < history.length; index++) {
    const event = asObject(history[index]);
    const timestamp = event?.at;
    if (!event || event.revision !== index + 1 || typeof timestamp !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(timestamp) || !Number.isFinite(Date.parse(timestamp)) || new Date(timestamp).toISOString() !== timestamp || timestamp < previousTime ||
        (index === 0 ? event.state !== 'active' || timestamp !== provedAt : !(previousState === 'active' && (event.state === 'suspended' || event.state === 'revoked') || previousState === 'suspended' && event.state === 'revoked'))) return false;
    previousState = event.state as string;
    previousTime = timestamp;
  }
  return previousState === state;
}

/** The CA is authoritative for this lookup; invalid or inconsistent answers fail closed. */
export class CovilCa {
  constructor(private readonly baseUrl: URL, private readonly timeoutMs = 10_000, private readonly retries = 2, private readonly request: typeof fetch = fetch) {
    if (baseUrl.protocol !== 'https:' || baseUrl.username || baseUrl.password || baseUrl.search || baseUrl.hash ||
        !Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || !Number.isSafeInteger(retries) || retries < 0 || retries > 2) throw new TypeError('Invalid CA configuration');
  }

  async lookup(keyId: string): Promise<KeyLookup> {
    if (!keyIdPattern.test(keyId)) return { status: 'unknown' };
    const base = new URL(this.baseUrl);
    if (!base.pathname.endsWith('/')) base.pathname += '/';
    const url = new URL(`v1/keys/${encodeURIComponent(keyId)}`, base);
    for (let attempt = 0; attempt <= this.retries; attempt++) {
      try {
        const response = await this.request(url, { redirect: 'error', signal: AbortSignal.timeout(this.timeoutMs), headers: { accept: 'application/json' } });
        if (response.status === 429 || response.status === 502 || response.status === 503 || response.status === 504) { await response.body?.cancel(); continue; }
        if ((response.status !== 200 && response.status !== 404) || !response.body) { await response.body?.cancel(); return { status: 'unavailable' }; }
        const chunks: Uint8Array[] = [];
        let size = 0;
        for await (const chunk of response.body) {
          size += chunk.length;
          if (size > 16_384) return { status: 'unavailable' };
          chunks.push(chunk);
        }
        let data: Record<string, unknown> | undefined;
        try { data = asObject(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)))); }
        catch { return { status: 'unavailable' }; }
        if (response.status === 404) return data?.schemaVersion === '1' && asObject(data.error)?.code === 'key_not_found' ? { status: 'unknown' } : { status: 'unavailable' };
        const identity = asObject(data?.identity), key = asObject(data?.key), binding = asObject(data?.binding);
        if (data?.schemaVersion !== '1' || key?.id !== keyId || key.algorithm !== 'Ed25519' ||
            typeof key.publicKey !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(key.publicKey) ||
            !['active', 'suspended', 'revoked'].includes(String(key.state)) ||
            typeof identity?.id !== 'string' || !identity.id || typeof identity.kind !== 'string' || !identity.kind ||
            typeof identity.verification !== 'string' || !identity.verification || binding?.subjectId !== identity.id ||
            typeof binding.proofMethod !== 'string' || !binding.proofMethod || !validHistory(data.history, key.revision, key.state, binding.provedAt)) return { status: 'unavailable' };
        const raw = Buffer.from(key.publicKey, 'base64url');
        if (raw.length !== 32 || raw.toString('base64url') !== key.publicKey || `ed25519-sha256:${createHash('sha256').update(raw).digest('hex')}` !== keyId) return { status: 'unavailable' };
        return { status: 'found', state: key.state as 'active' | 'suspended' | 'revoked', subjectId: identity.id,
          publicKey: createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), raw]), format: 'der', type: 'spki' }) };
      } catch {
        // Transport failure and timeout are retryable; malformed data is never accepted.
      }
    }
    return { status: 'unavailable' };
  }
}
