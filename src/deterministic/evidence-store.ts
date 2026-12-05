import { createHash } from 'node:crypto';
import type { EvidenceReference } from './contracts.js';

/** Ephemeral private evidence; a separate instance is required per inspection. */
export class EvidenceStore {
  private readonly items = new Map<string, Buffer>();
  private size = 0;
  private readonly references = new Map<string, EvidenceReference>();
  constructor(private readonly maxBytes = 8 * 1024 * 1024) {
    if (!Number.isSafeInteger(maxBytes) || maxBytes < 1) throw new TypeError('Invalid evidence limit');
  }
  put(bytes: Uint8Array, mediaType: string): EvidenceReference {
    if (mediaType.length > 255 || !/^[a-z0-9.+-]+\/[a-z0-9.+-]+$/i.test(mediaType)) throw new TypeError('Invalid media type');
    const sha256 = createHash('sha256').update(bytes).digest('hex');
    if (!this.items.has(sha256)) {
      if (bytes.byteLength > this.maxBytes - this.size) throw new RangeError('Evidence limit');
      this.items.set(sha256, Buffer.from(bytes));
      this.size += bytes.byteLength;
    }
    const reference: EvidenceReference = { sha256, bytes: bytes.byteLength, mediaType, private: true };
    if (!this.references.has(sha256)) this.references.set(sha256, reference);
    return { ...reference };
  }
  get(reference: EvidenceReference): Buffer {
    const value = this.items.get(reference.sha256);
    if (!value || reference.private !== true || value.length !== reference.bytes || createHash('sha256').update(value).digest('hex') !== reference.sha256) throw new Error('Evidence integrity failure');
    return Buffer.from(value);
  }
  /** Includes nested ledger fragments and complementary evidence, not only top-level references. */
  listReferences(): EvidenceReference[] { return [...this.references.values()].map(reference => ({ ...reference })); }
  clear(): void { this.items.clear(); this.references.clear(); this.size = 0; }
}
