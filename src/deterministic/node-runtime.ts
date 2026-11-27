import { realpathSync } from 'node:fs';
import { isAbsolute } from 'node:path';

/** Resolves only the trusted Node runtime launching Inspect; VLG data cannot influence it. */
export function nodeRuntime(): { executable: string; mountSource?: string; mountTarget?: string } {
  const executable = realpathSync(process.execPath);
  if (!isAbsolute(executable)) throw new Error('invalid_node_runtime');
  if (executable.startsWith('/usr/')) return { executable: '/usr/bin/node' };
  return { executable: '/opt/covil-node-runtime/bin/node', mountSource: executable, mountTarget: '/opt/covil-node-runtime/bin/node' };
}
