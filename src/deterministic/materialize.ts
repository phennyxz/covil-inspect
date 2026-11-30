import { constants } from 'node:fs';
import { chmod, mkdir, mkdtemp, open, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { InspectionBudget } from './budget.js';

/** Only call with the files returned by the validated HOM-002 ZIP/SDP pipeline. */
export async function withMaterializedFiles<T>(files: ReadonlyMap<string, Buffer>, use: (directory: string) => Promise<T>, budget?: InspectionBudget, signal?: AbortSignal): Promise<T> {
  if (files.size > 4096) throw new RangeError('Materialization file limit');
  const directory = await mkdtemp(join(tmpdir(), 'covil-inspect-'));
  let failure: unknown;
  try {
    let total = 0;
    for (const [name, bytes] of files) {
      budget?.check(signal);
      budget?.claimMetadataEntry(signal);
      const parts = name.split('/');
      if (!name || name.includes('\\') || name.includes('\0') || name.startsWith('/') || /^[A-Za-z]:/.test(name) || parts.length > 128 || parts.some(part => !part || part === '.' || part === '..')) throw new Error('Unsafe materialization path');
      if (bytes.length > 256 * 1024 * 1024 - total) throw new RangeError('Materialization byte limit');
      total += bytes.length;
      budget?.chargeMaterializedBytes(bytes.length, signal);
      const path = join(directory, ...parts);
      if (parts.length > 1) await mkdir(join(directory, ...parts.slice(0, -1)), { recursive: true, mode: 0o700 });
      const file = await open(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
      try { await file.writeFile(bytes); await file.chmod(0o400); } finally { await file.close(); }
    }
    await chmod(directory, 0o700);
    return await use(directory);
  } catch (error) { failure = error; throw error; }
  finally {
    try { await rm(directory, { recursive: true, force: true }); }
    catch (error) { if (failure) throw new AggregateError([failure, error], 'Materialization and cleanup failed'); throw error; }
  }
}
