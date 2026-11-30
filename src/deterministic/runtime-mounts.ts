/** Ubuntu usrmerge aliases needed by both version probes and scanner invocations. */
export function usrMergeRuntimeMountArgs(): string[] {
  return ['--symlink', 'usr/bin', '/bin', '--symlink', 'usr/lib', '/lib', '--symlink', 'usr/lib64', '/lib64'];
}
