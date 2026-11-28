/** Recognize known Bubblewrap namespace denials without exposing native stderr. */
export function isNamespaceSetupFailure(bytes: Uint8Array): boolean {
  const text = Buffer.from(bytes).toString('utf8').toLowerCase();
  return text.includes('no permissions to create new namespace') ||
    text.includes('creating new namespace failed') ||
    text.includes('operation not permitted') && text.includes('namespace');
}
