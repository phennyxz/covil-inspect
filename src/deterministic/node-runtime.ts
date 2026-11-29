import { realpathSync } from 'node:fs';
import { isAbsolute, join } from 'node:path';

/** Resolves only the trusted Node runtime launching Inspect; VLG data cannot influence it. */
export function nodeRuntime(): { executable: string; mountSource?: string; mountTarget?: string } {
  const executable = realpathSync(process.execPath);
  if (!isAbsolute(executable)) throw new Error('invalid_node_runtime');
  if (executable.startsWith('/usr/')) return { executable: '/usr/bin/node' };
  return { executable: '/opt/covil-node-runtime/bin/node', mountSource: executable, mountTarget: '/opt/covil-node-runtime/bin/node' };
}

/** Minimal, fixed Retire.js module/runtime mounts shared by probe and scan. */
export function retireRuntimeMountArgs(cwd = process.cwd()): string[] {
  const modules = join(cwd, 'node_modules');
  const args = ['--dir', '/opt', '--dir', '/opt/covil-node-modules', '--dir', '/opt/covil-node-modules/node_modules'];
  for (const name of ['retire', 'astronomical', 'commander', 'walkdir', 'zod', 'meriyah']) args.push('--ro-bind', join(modules, name), `/opt/covil-node-modules/node_modules/${name}`);
  const runtime = nodeRuntime();
  if (runtime.mountSource && runtime.mountTarget) args.push('--dir', '/opt/covil-node-runtime', '--dir', '/opt/covil-node-runtime/bin', '--ro-bind', runtime.mountSource, runtime.mountTarget);
  return args;
}

export const RETIRE_CLI_PATH = '/opt/covil-node-modules/node_modules/retire/lib/cli.js';
