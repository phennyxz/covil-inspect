import { fromBuffer, type Entry, type ZipFile } from 'yauzl';
import CRC32 from 'crc-32';

export class InvalidZip extends Error {}
export class ZipLimit extends Error {}
export interface ZipLimits { maxFiles: number; maxUncompressed: number; maxRatio: number; maxDepth?: number }
export const DEFAULT_ZIP_LIMITS: ZipLimits = { maxFiles: 4096, maxUncompressed: 256 * 1024 * 1024, maxRatio: 100, maxDepth: 128 };

function checkExtras(bytes: Buffer, start: number, size: number): void {
  const end = start + size;
  for (let pos = start; pos < end;) {
    if (pos + 4 > end) throw new InvalidZip('truncated extra field');
    const id = bytes.readUInt16LE(pos), length = bytes.readUInt16LE(pos + 2);
    if (pos + 4 + length > end) throw new InvalidZip('truncated extra field');
    if (id === 1) throw new ZipLimit('ZIP64 unsupported');
    pos += 4 + length;
  }
}

function next(zip: ZipFile): Promise<Entry | undefined> {
  return new Promise((resolve, reject) => {
    const cleanup = () => { zip.off('entry', onEntry); zip.off('end', onEnd); zip.off('error', onError); };
    const onEntry = (entry: Entry) => { cleanup(); resolve(entry); };
    const onEnd = () => { cleanup(); resolve(undefined); };
    const onError = (error: Error) => { cleanup(); reject(new InvalidZip('central directory', { cause: error })); };
    zip.once('entry', onEntry); zip.once('end', onEnd); zip.once('error', onError); zip.readEntry();
  });
}
function openZip(bytes: Buffer): Promise<ZipFile> {
  return new Promise((resolve, reject) => fromBuffer(bytes, { lazyEntries: true, decodeStrings: false, validateEntrySizes: true }, (error, zip) => error ? reject(new InvalidZip('ZIP structure', { cause: error })) : resolve(zip)));
}
function streamEntry(zip: ZipFile, entry: Entry): Promise<NodeJS.ReadableStream> {
  return new Promise((resolve, reject) => zip.openReadStream(entry, (error, stream) => error ? reject(new InvalidZip('ZIP entry', { cause: error })) : resolve(stream)));
}

/** Reads payload bytes without extracting to disk. All limits apply as bytes are expanded. */
export async function readZip(bytes: Buffer, limits: ZipLimits = DEFAULT_ZIP_LIMITS): Promise<Map<string, Buffer>> {
  const maxDepth = limits.maxDepth ?? 128;
  if (!Number.isSafeInteger(limits.maxFiles) || limits.maxFiles < 1 || !Number.isSafeInteger(limits.maxUncompressed) || limits.maxUncompressed < 0 || !Number.isFinite(limits.maxRatio) || limits.maxRatio < 1 || !Number.isSafeInteger(maxDepth) || maxDepth < 1) throw new TypeError('Invalid ZIP limits');
  let zip: ZipFile | undefined;
  try {
    let eocd = -1;
    for (let pos = bytes.length - 22; pos >= Math.max(0, bytes.length - 65557); pos--) {
      if (bytes.readUInt32LE(pos) === 0x06054b50 && pos + 22 + bytes.readUInt16LE(pos + 20) === bytes.length) { eocd = pos; break; }
    }
    if (eocd < 0) throw new InvalidZip('missing end record');
    const count = bytes.readUInt16LE(eocd + 10), centralSize = bytes.readUInt32LE(eocd + 12), centralStart = bytes.readUInt32LE(eocd + 16);
    if (count === 0xffff || centralSize === 0xffffffff || centralStart === 0xffffffff) throw new ZipLimit('ZIP64 unsupported');
    if (bytes.readUInt16LE(eocd + 4) !== 0 || bytes.readUInt16LE(eocd + 6) !== 0 || bytes.readUInt16LE(eocd + 8) !== count || centralStart + centralSize !== eocd) throw new InvalidZip('inconsistent end record');
    if (count > limits.maxFiles) throw new ZipLimit('file count');
    let central = centralStart;
    for (let index = 0; index < count; index++) {
      if (central + 46 > eocd || bytes.readUInt32LE(central) !== 0x02014b50) throw new InvalidZip('central directory record');
      const nameLength = bytes.readUInt16LE(central + 28), extraLength = bytes.readUInt16LE(central + 30), commentLength = bytes.readUInt16LE(central + 32);
      const end = central + 46 + nameLength + extraLength + commentLength;
      if (end > eocd || bytes.readUInt16LE(central + 34) !== 0) throw new InvalidZip('central directory bounds');
      checkExtras(bytes, central + 46 + nameLength, extraLength);
      central = end;
    }
    if (central !== eocd) throw new InvalidZip('central directory size');
    zip = await openZip(bytes);
    if (zip.entryCount > limits.maxFiles) throw new ZipLimit('file count');
    const result = new Map<string, Buffer>();
    const portable = new Set<string>();
    const ranges: Array<[number, number]> = [];
    let total = 0;
    for (;;) {
      const entry = await next(zip);
      if (!entry) break;
      if (result.size >= limits.maxFiles) throw new ZipLimit('file count');
      if (entry.extraFields.some(field => field.id === 0x0001)) throw new ZipLimit('ZIP64 unsupported');
      let name: string;
      try { name = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(entry.fileNameRaw); }
      catch { throw new InvalidZip('invalid UTF-8'); }
      const parts = name.split('/');
      if (parts.length > maxDepth) throw new ZipLimit('path depth');
      if (!name || name.includes('\\') || name.includes('\0') || name.startsWith('/') || /^[A-Za-z]:/.test(name) || parts.some(p => !p || p === '.' || p === '..')) throw new InvalidZip('unsafe path');
      const key = name.normalize('NFC').toLowerCase();
      if (result.has(name) || portable.has(key)) throw new InvalidZip('path collision');
      for (const previous of portable) if (previous.startsWith(`${key}/`) || key.startsWith(`${previous}/`)) throw new InvalidZip('file path collision');
      portable.add(key);
      const unix = (entry.versionMadeBy >>> 8) === 3;
      const mode = entry.externalFileAttributes >>> 16;
      const type = mode & 0o170000;
      if ((unix && type !== 0 && type !== 0o100000) || (entry.externalFileAttributes & 0x10) !== 0 || (entry.generalPurposeBitFlag & ~0x080e) !== 0 || ![0, 8].includes(entry.compressionMethod)) throw new InvalidZip('unsafe entry');
      const offset = entry.relativeOffsetOfLocalHeader;
      if (offset < 0 || offset + 30 > bytes.length || bytes.readUInt32LE(offset) !== 0x04034b50) throw new InvalidZip('local header');
      const localFlags = bytes.readUInt16LE(offset + 6), localMethod = bytes.readUInt16LE(offset + 8);
      const n = bytes.readUInt16LE(offset + 26), x = bytes.readUInt16LE(offset + 28);
      const start = offset + 30 + n + x, end = start + entry.compressedSize;
      if (bytes.readUInt16LE(offset + 4) !== entry.versionNeededToExtract || localFlags !== entry.generalPurposeBitFlag || localMethod !== entry.compressionMethod || bytes.readUInt16LE(offset + 10) !== entry.lastModFileTime || bytes.readUInt16LE(offset + 12) !== entry.lastModFileDate || end > centralStart || !bytes.subarray(offset + 30, offset + 30 + n).equals(entry.fileNameRaw)) throw new InvalidZip('inconsistent local header');
      if (!(localFlags & 8) && (bytes.readUInt32LE(offset + 14) !== entry.crc32 || bytes.readUInt32LE(offset + 18) !== entry.compressedSize || bytes.readUInt32LE(offset + 22) !== entry.uncompressedSize)) throw new InvalidZip('inconsistent local sizes');
      checkExtras(bytes, offset + 30 + n, x);
      let rangeEnd = end;
      if (localFlags & 8) {
        for (const [field, expected] of [[14, entry.crc32], [18, entry.compressedSize], [22, entry.uncompressedSize]] as const) {
          const value = bytes.readUInt32LE(offset + field);
          if (value !== 0 && value !== expected) throw new InvalidZip('inconsistent local descriptor fields');
        }
        const matches = (pos: number) => pos + 12 <= centralStart && bytes.readUInt32LE(pos) === entry.crc32 && bytes.readUInt32LE(pos + 4) === entry.compressedSize && bytes.readUInt32LE(pos + 8) === entry.uncompressedSize;
        const unsigned = matches(end);
        const signed = end + 4 <= centralStart && bytes.readUInt32LE(end) === 0x08074b50 && matches(end + 4);
        if (unsigned === signed) throw new InvalidZip('invalid or ambiguous data descriptor');
        rangeEnd = end + (signed ? 16 : 12);
      }
      if (rangeEnd > centralStart) throw new InvalidZip('entry overlaps central directory');
      if (ranges.some(([a, b]) => offset < b && rangeEnd > a)) throw new InvalidZip('overlapping entries');
      ranges.push([offset, rangeEnd]);
      if (entry.uncompressedSize > limits.maxUncompressed - total || entry.uncompressedSize > entry.compressedSize * limits.maxRatio) throw new ZipLimit('expansion');
      const output = Buffer.allocUnsafe(entry.uncompressedSize);
      let length = 0, crc = 0;
      const stream = await streamEntry(zip, entry);
      try {
        for await (const part of stream as AsyncIterable<Buffer>) {
          length += part.length;
          if (length > limits.maxUncompressed - total || length > entry.compressedSize * limits.maxRatio) throw new ZipLimit('expansion');
          crc = CRC32.buf(part, crc);
          if (length > output.length) throw new InvalidZip('entry size mismatch');
          part.copy(output, length - part.length);
        }
      } catch (error) {
        if (error instanceof Error && (['Z_DATA_ERROR', 'Z_BUF_ERROR'].includes((error as NodeJS.ErrnoException).code ?? '') || /^(too many|not enough) bytes in the stream\./.test(error.message))) throw new InvalidZip('invalid compressed data', { cause: error });
        throw error;
      }
      if (length !== entry.uncompressedSize || (crc >>> 0) !== entry.crc32) throw new InvalidZip('entry size or CRC mismatch');
      total += length;
      result.set(name, output);
    }
    ranges.sort((a, b) => a[0] - b[0]);
    let cursor = 0;
    for (const [start, end] of ranges) {
      if (start !== cursor) throw new InvalidZip('unaccounted ZIP data');
      cursor = end;
    }
    if (cursor !== centralStart) throw new InvalidZip('unaccounted ZIP data');
    return result;
  } finally { zip?.close(); }
}
