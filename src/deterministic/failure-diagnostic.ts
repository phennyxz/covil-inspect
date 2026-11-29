/** Maps native process text to fixed, non-sensitive operational categories. */
export type FailureDiagnosticCode = 'namespace_unavailable' | 'mount_source_missing' | 'mount_permission_denied' | 'runtime_missing' | 'runtime_incompatible' | 'dependency_missing' | 'arguments_rejected' | 'resource_exhausted' | 'database_unavailable' | 'git_context_unavailable' | 'manifest_not_found' | 'rules_invalid' | 'scanner_failed' | 'process_launch_failed';

export function classifyProcessFailure(bytes: Uint8Array, context: 'probe' | 'scan'): FailureDiagnosticCode {
  const text = Buffer.from(bytes).toString('utf8').slice(0, 16_384).toLowerCase();
  if (/creating new namespace failed|no permissions to create new namespace|operation not permitted.*namespace/.test(text)) return 'namespace_unavailable';
  if (/bind .* (no such file|not found)|source path .* (does not exist|not found)|no such file or directory.*\/(usr|opt|db|rules|input)/.test(text)) return 'mount_source_missing';
  if (/permission denied|access denied|operation not permitted/.test(text)) return 'mount_permission_denied';
  if (/error while loading shared libraries|cannot open shared object file|exec format error|bad interpreter/.test(text)) return 'runtime_incompatible';
  if (/cannot find module|module not found|no module named|modulenotfounderror|importerror/.test(text)) return 'dependency_missing';
  if (/unknown flag|unknown option|invalid value for|unrecognized arguments|flag provided but not defined/.test(text)) return 'arguments_rejected';
  if (/resource temporarily unavailable|cannot allocate memory|out of memory|address space limit|too many processes/.test(text)) return 'resource_exhausted';
  if (/could not load db|database .* (missing|unavailable|not found)|no database available/.test(text)) return 'database_unavailable';
  if (/not a git repository|git executable.*(not found|missing)|failed to .*git/.test(text)) return 'git_context_unavailable';
  if (/no package sources found|no lockfiles? found|no manifest/.test(text)) return 'manifest_not_found';
  if (/invalid rule|failed to load rule|error parsing.*rule/.test(text)) return 'rules_invalid';
  if (context === 'probe' && /command not found|no such file or directory/.test(text)) return 'runtime_missing';
  return context === 'probe' ? 'runtime_missing' : 'scanner_failed';
}
