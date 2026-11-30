import { constants } from 'node:fs';
import { access, stat } from 'node:fs/promises';

/** Ubuntu's public CA bundle. It is the only host trust-store file exposed to Semgrep. */
export const SEMGREP_CA_BUNDLE_PATH = '/etc/ssl/certs/ca-certificates.crt';

export async function semgrepCaBundleAvailable(path = SEMGREP_CA_BUNDLE_PATH): Promise<boolean> {
  try {
    const info = await stat(path);
    if (!info.isFile()) return false;
    await access(path, constants.R_OK);
    return true;
  } catch {
    return false;
  }
}

/** Adds only the parent directories and one read-only public bundle to a fresh bwrap root. */
export function semgrepCaBundleMountArgs(): string[] {
  return [
    '--dir', '/etc', '--dir', '/etc/ssl', '--dir', '/etc/ssl/certs',
    '--ro-bind', SEMGREP_CA_BUNDLE_PATH, SEMGREP_CA_BUNDLE_PATH,
  ];
}
