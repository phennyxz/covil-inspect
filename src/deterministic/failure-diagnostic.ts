/** Maps native process text to fixed, non-sensitive operational categories. */
export type FailureDiagnosticCode = 'namespace_unavailable' | 'mount_source_missing' | 'mount_permission_denied' | 'runtime_missing' | 'runtime_incompatible' | 'dependency_missing' | 'arguments_rejected' | 'resource_exhausted' | 'database_unavailable' | 'git_context_unavailable' | 'manifest_not_found' | 'rules_invalid' | 'scanner_failed' | 'probe_failed' | 'process_launch_failed';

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
  if (context === 'probe' && /(?:\/usr\/bin\/semgrep|\/bin\/sh|exec(?:utable)?).*?(?:not found|no such file or directory)/.test(text)) return 'runtime_missing';
  return context === 'probe' ? 'probe_failed' : 'scanner_failed';
}

/** One-line diagnostic for the trusted Semgrep version probe only; never captures env or VLG input. */
export function sanitizeSemgrepProbeDiagnostic(bytes: Uint8Array): string {
  const text = Buffer.from(bytes).toString('utf8').replace(/\u001b\[[0-9;]*m/g, '');
  const lines = text.split(/\r?\n/).map(part => part.trim()).filter(Boolean);
  const causal = lines.filter(line =>
    /fatal error|exception|unix\.unix_error|sys_error|(?:file|permission|module|import|runtime|os)error|error:|failed to|not found|namespace|operation not permitted|no permissions/i.test(line) &&
    !/^(?:called from|raised at|re-raised at)\b/i.test(line),
  );
  const selected = causal.slice(0, 3);
  if (!selected.length) return lines.some(line => /^(?:called from|raised at|re-raised at)\b/i.test(line)) ? 'no_causal_runtime_diagnostic' : 'no_native_diagnostic';
  return selected.map(line => line
    .replace(/(?:gh[pousr]_[A-Za-z0-9]{16,}|AKIA[A-Z0-9]{16})/g, '<redacted>')
    .replace(/\b(token|secret|password|authorization|api[_-]?key)\s*[:=]\s*[^\s,;]+/ig, '$1=<redacted>')
    .replace(/\/home\/[^/\s:'"]+/g, '/home/<user>')
    .replace(/\/tmp\/[^/\s:'"]+/g, '/tmp/<temporary>')
    .replace(/[\u0000-\u001f\u007f]/g, ' ')
    .slice(0, 320)).join('\n').slice(0, 960);
}
