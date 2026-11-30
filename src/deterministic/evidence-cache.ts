import { createHash, timingSafeEqual } from 'node:crypto';
import { isInspectorResult, type InspectorResult } from './contracts.js';

export interface CacheIdentity {
  owner: string;
  objectSha256: string;
  inspector: string;
  version: string;
  configurationSha256: string;
  rulesSha256: string;
}

interface CacheEntry { observedAt: number; expiresAt: number; digest: Buffer; serialized: Buffer }

function cacheKey(identity: CacheIdentity): string {
  for (const hash of [identity.objectSha256, identity.configurationSha256, identity.rulesSha256]) if (!/^[0-9a-f]{64}$/.test(hash)) throw new TypeError('Invalid cache identity');
  if (!identity.owner || identity.owner.length > 256 || !identity.inspector || identity.inspector.length > 128 || !identity.version || identity.version.length > 256) throw new TypeError('Invalid cache identity');
  return JSON.stringify([identity.owner, identity.objectSha256, identity.inspector, identity.version, identity.configurationSha256, identity.rulesSha256]);
}

/** Bounded, process-local cache. Only completed results can be reused. */
export class EvidenceCache {
  private readonly entries = new Map<string, CacheEntry>();
  constructor(private readonly maxEntries = 64, private readonly maxEntryBytes = 1024 * 1024) {
    if (!Number.isSafeInteger(maxEntries) || maxEntries < 1 || !Number.isSafeInteger(maxEntryBytes) || maxEntryBytes < 1) throw new TypeError('Invalid cache limits');
  }
  put(identity: CacheIdentity, result: InspectorResult, expiresAt: number, now: number): void {
    const key = cacheKey(identity);
    if (!isInspectorResult(result) || !Number.isSafeInteger(now) || !Number.isSafeInteger(expiresAt) || expiresAt <= now || result.status !== 'completed' || result.coverage.skipped !== 0 || result.evidence.length !== 0 || result.inspector !== identity.inspector || result.version !== identity.version || result.inputSha256 !== identity.objectSha256 || result.configurationSha256 !== identity.configurationSha256 || result.rulesSha256 !== identity.rulesSha256 || Date.parse(result.observedAt) > now) throw new TypeError('Incompatible cache result');
    const serialized = Buffer.from(JSON.stringify(result));
    if (serialized.length > this.maxEntryBytes) throw new RangeError('Cache entry exceeds limit');
    const digest = createHash('sha256').update(serialized).digest();
    this.entries.delete(key);
    if (this.entries.size >= this.maxEntries) this.entries.delete(this.entries.keys().next().value!);
    this.entries.set(key, { observedAt: Date.parse(result.observedAt), expiresAt, digest, serialized });
  }
  get(identity: CacheIdentity, now: number): InspectorResult | undefined {
    if (!Number.isSafeInteger(now)) throw new TypeError('Invalid time');
    const key = cacheKey(identity), entry = this.entries.get(key);
    if (!entry) return undefined;
    const digest = createHash('sha256').update(entry.serialized).digest();
    if (entry.observedAt > now || entry.expiresAt <= now || !timingSafeEqual(digest, entry.digest)) { this.entries.delete(key); return undefined; }
    return JSON.parse(entry.serialized.toString('utf8')) as InspectorResult;
  }
}
