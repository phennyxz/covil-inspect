import { createHash, randomUUID } from 'node:crypto';
import { open, mkdir, unlink } from 'node:fs/promises';
import { join } from 'node:path';

export const DEFAULT_MAX_BYTES = 64 * 1024 * 1024;

export type Reception =
  | { status: 'received'; sha256: string; size: number; quarantineId: string }
  | { status: 'refused'; reason: 'input_limit' | 'interrupted' | 'storage_failure' };

/** A completed receipt is not a validated VLG and is not an inspection verdict. */
export async function receive(
  input: AsyncIterable<Uint8Array> | Iterable<Uint8Array>, directory: string, maxBytes = DEFAULT_MAX_BYTES,
): Promise<Reception> {
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 0) throw new RangeError('Invalid input limit');
  const id = randomUUID();
  const path = join(directory, id);
  let file;
  try {
    await mkdir(directory, { recursive: true, mode: 0o700 });
    file = await open(path, 'wx', 0o600);
  } catch {
    return { status: 'refused', reason: 'storage_failure' };
  }
  let complete = false;
  let reason: 'input_limit' | 'interrupted' | 'storage_failure' = 'interrupted';
  try {
    const hash = createHash('sha256');
    let size = 0;
    for await (const chunk of input) {
      if (!(chunk instanceof Uint8Array)) throw new TypeError('Invalid input chunk');
      if (chunk.byteLength > maxBytes - size) {
        reason = 'input_limit';
        return { status: 'refused', reason };
      }
      size += chunk.byteLength;
      hash.update(chunk);
      try {
        let offset = 0;
        while (offset < chunk.byteLength) {
          const result = await file.write(chunk, offset, chunk.byteLength - offset);
          if (result.bytesWritten === 0) throw new Error('Short write');
          offset += result.bytesWritten;
        }
      } catch {
        reason = 'storage_failure';
        return { status: 'refused', reason };
      }
    }
    try {
      await file.close();
    } catch {
      reason = 'storage_failure';
      return { status: 'refused', reason };
    }
    complete = true;
    return { status: 'received', sha256: hash.digest('hex'), size, quarantineId: id };
  } catch {
    return { status: 'refused', reason };
  } finally {
    if (!complete) {
      await file.close().catch(() => undefined);
      await unlink(path).catch(() => undefined);
    }
  }
}
