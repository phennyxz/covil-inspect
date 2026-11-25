import { createHash, randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import { open, unlink, type FileHandle } from 'node:fs/promises';
import { isAbsolute, resolve, sep } from 'node:path';

export const DEFAULT_MAX_BYTES = 64 * 1024 * 1024;

type Refusal = 'input_limit' | 'interrupted' | 'storage_failure' | 'internal_error';
export interface QuarantineIO { open: typeof open; unlink: typeof unlink }
const defaultIO: QuarantineIO = { open, unlink };
export type Reception =
  | { status: 'received'; sha256: string; size: number; quarantineId: string; device: string; inode: string }
  | { status: 'storage_failed'; reason: 'storage_failure'; sha256: string; size: number; cleanupErrors?: string[] }
  | { status: 'refused'; reason: Refusal; cleanupErrors?: string[] };

// Linux /proc/self/fd gives an anchored directory handle in the absence of openat in Node.
async function openPrivateDirectory(path: string, io: QuarantineIO): Promise<FileHandle> {
  if (process.platform !== 'linux' || !isAbsolute(path) || typeof process.getuid !== 'function') {
    throw new Error('A Linux absolute directory path is required');
  }
  const parts = resolve(path).split(sep).filter(Boolean);
  let current = await io.open('/', constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
  try {
    for (const part of parts) {
      const next = await io.open(`/proc/self/fd/${current.fd}/${part}`, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
      try { await current.close(); } catch (error) { await next.close(); throw error; }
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
  input: AsyncIterable<Uint8Array> | Iterable<Uint8Array>, directory: string, maxBytes = DEFAULT_MAX_BYTES, io: QuarantineIO = defaultIO,
): Promise<Reception> {
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 0) throw new RangeError('Invalid input limit');
  let dir: FileHandle;
  try { dir = await openPrivateDirectory(directory, io); }
  catch { return { status: 'refused', reason: 'storage_failure' }; }
  const id = randomUUID();
  const path = `/proc/self/fd/${dir.fd}/${id}`;
  let file: FileHandle | undefined;
  let created = false;
  let reason: Refusal | undefined;
  let result: Reception | undefined;
  let completedInput: { sha256: string; size: number } | undefined;
  const cleanupErrors: string[] = [];
  try {
    try { file = await io.open(path, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | constants.O_NOFOLLOW, 0o600); created = true; }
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
        completedInput = { sha256: hash.digest('hex'), size };
        try {
          await file.sync();
          const identity = await file.stat({ bigint: true });
          if (!identity.isFile() || identity.size !== BigInt(size)) throw new Error('Quarantine file changed');
          await file.close();
          file = undefined;
          await dir.sync();
          result = { status: 'received', ...completedInput, quarantineId: id, device: String(identity.dev), inode: String(identity.ino) };
        } catch { reason = 'storage_failure'; }
      }
    }
    if (reason) {
      if (file) {
        try { await file.close(); } catch { cleanupErrors.push('close'); }
      }
      if (created) {
        try { await io.unlink(path); await dir.sync(); }
        catch (error) {
          if ((error as NodeJS.ErrnoException).code !== 'ENOENT') cleanupErrors.push('unlink_or_sync');
        }
      }
    }
  } finally {
    try { await dir.close(); } catch { cleanupErrors.push('directory_close'); }
  }
  if (completedInput && (!result || cleanupErrors.length)) return { status: 'storage_failed', reason: 'storage_failure', ...completedInput, ...(cleanupErrors.length ? { cleanupErrors } : {}) };
  if (cleanupErrors.length) return { status: 'refused', reason: 'storage_failure', cleanupErrors };
  return result ?? { status: 'refused', reason: reason ?? 'internal_error' };
}

/** Read only through the anchored directory, and return only the bytes verified against the receipt. */
export async function readQuarantine(directory: string, receipt: Extract<Reception, { status: 'received' }>, maxBytes = DEFAULT_MAX_BYTES, io: QuarantineIO = defaultIO): Promise<Buffer> {
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(receipt.quarantineId) ||
      !/^[0-9a-f]{64}$/.test(receipt.sha256) || !Number.isSafeInteger(receipt.size) || receipt.size < 0 ||
      !Number.isSafeInteger(maxBytes) || maxBytes < receipt.size) throw new Error('Invalid quarantine receipt');
  const dir = await openPrivateDirectory(directory, io);
  try {
    const file = await io.open(`/proc/self/fd/${dir.fd}/${receipt.quarantineId}`, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
      const info = await file.stat({ bigint: true });
      if (!info.isFile() || String(info.dev) !== receipt.device || String(info.ino) !== receipt.inode || info.size !== BigInt(receipt.size) ||
          info.uid !== BigInt(process.getuid!()) || (info.mode & 0o077n) !== 0n) throw new Error('Quarantine identity mismatch');
      const output = Buffer.alloc(receipt.size);
      let offset = 0;
      while (offset < output.length) {
        const { bytesRead } = await file.read(output, offset, output.length - offset, offset);
        if (!bytesRead) throw new Error('Quarantine file truncated');
        offset += bytesRead;
      }
      const after = await file.stat({ bigint: true });
      if (after.size !== info.size || after.mtimeNs !== info.mtimeNs || after.ctimeNs !== info.ctimeNs ||
          createHash('sha256').update(output).digest('hex') !== receipt.sha256) throw new Error('Quarantine integrity mismatch');
      return output;
    } finally { await file.close(); }
  } finally { await dir.close(); }
}
