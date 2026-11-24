import { createHash, randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import { open, unlink, type FileHandle } from 'node:fs/promises';
import { isAbsolute, resolve, sep } from 'node:path';

export const DEFAULT_MAX_BYTES = 64 * 1024 * 1024;

type Refusal = 'input_limit' | 'interrupted' | 'storage_failure' | 'internal_error';
export type Reception =
  | { status: 'received'; sha256: string; size: number; quarantineId: string }
  | { status: 'refused'; reason: Refusal; cleanupErrors?: string[] };

// Linux /proc/self/fd gives an anchored directory handle in the absence of openat in Node.
async function openPrivateDirectory(path: string): Promise<FileHandle> {
  if (process.platform !== 'linux' || !isAbsolute(path) || typeof process.getuid !== 'function') {
    throw new Error('A Linux absolute directory path is required');
  }
  const parts = resolve(path).split(sep).filter(Boolean);
  let current = await open('/', constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
  try {
    for (const part of parts) {
      const next = await open(`/proc/self/fd/${current.fd}/${part}`, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
      await current.close();
      current = next;
    }
    const info = await current.stat();
    if (!info.isDirectory() || info.uid !== process.getuid() || (info.mode & 0o077) !== 0) {
      throw new Error('Quarantine directory is not private and owned by this process');
    }
    return current;
  } catch (error) {
    await current.close();
    throw error;
  }
}

/** A completed receipt is not a validated VLG and is not an inspection verdict. */
export async function receive(
  input: AsyncIterable<Uint8Array> | Iterable<Uint8Array>, directory: string, maxBytes = DEFAULT_MAX_BYTES,
): Promise<Reception> {
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 0) throw new RangeError('Invalid input limit');
  let dir: FileHandle;
  try { dir = await openPrivateDirectory(directory); }
  catch { return { status: 'refused', reason: 'storage_failure' }; }
  const id = randomUUID();
  const path = `/proc/self/fd/${dir.fd}/${id}`;
  let file: FileHandle | undefined;
  let created = false;
  let reason: Refusal | undefined;
  let result: Reception | undefined;
  const cleanupErrors: string[] = [];
  try {
    try { file = await open(path, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | constants.O_NOFOLLOW, 0o600); created = true; }
    catch { reason = 'storage_failure'; }
    if (file) {
      const hash = createHash('sha256');
      let size = 0;
      try {
        for await (const chunk of input) {
          if (!(chunk instanceof Uint8Array)) { reason = 'internal_error'; break; }
          if (chunk.byteLength > maxBytes - size) { reason = 'input_limit'; break; }
          const bytes = Buffer.from(chunk);
          try {
            let offset = 0;
            while (offset < bytes.length) {
              const written = await file.write(bytes, offset, bytes.length - offset);
              if (written.bytesWritten <= 0) throw new Error('Short write');
              offset += written.bytesWritten;
            }
          } catch { reason = 'storage_failure'; break; }
          hash.update(bytes);
          size += bytes.length;
        }
      } catch { reason = 'interrupted'; }
      if (!reason) {
        try {
          await file.sync();
          await file.close();
          file = undefined;
          await dir.sync();
          result = { status: 'received', sha256: hash.digest('hex'), size, quarantineId: id };
        } catch { reason = 'storage_failure'; }
      }
    }
    if (reason) {
      if (file) {
        try { await file.close(); } catch { cleanupErrors.push('close'); }
      }
      if (created) {
        try { await unlink(path); await dir.sync(); }
        catch (error) {
          if ((error as NodeJS.ErrnoException).code !== 'ENOENT') cleanupErrors.push('unlink_or_sync');
        }
      }
    }
  } finally {
    try { await dir.close(); } catch { cleanupErrors.push('directory_close'); }
  }
  if (cleanupErrors.length) return { status: 'refused', reason: 'storage_failure', cleanupErrors };
  return result ?? { status: 'refused', reason: reason ?? 'internal_error' };
}
