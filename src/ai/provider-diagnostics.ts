export interface ProviderFailureDiagnostic {
  type: string;
  code: string | null;
  message: string;
  causeCode?: string;
  causeMessage?: string;
}

function safeText(value: string, limit: number): string {
  return value.replace(/https?:\/\/[^\s)]+/g, '[endpoint]')
    .replace(/\bBearer\s+\S+/gi, 'Bearer [redacted]')
    .replace(/\b(?:AIza|ya29\.)[A-Za-z0-9._-]+\b/g, '[credential]')
    .replace(/(?:\/home\/|\/tmp\/)[^\s:)]*/g, '[local-path]')
    .replace(/[\r\n\t]+/g, ' ').slice(0, limit);
}

export function providerFailureDiagnostic(error: unknown): ProviderFailureDiagnostic {
  const value = error instanceof Error ? error : new Error(String(error));
  const code = 'code' in value && typeof value.code === 'string' && /^[A-Za-z0-9_.:-]{1,80}$/.test(value.code) ? value.code : null;
  const cause = value.cause && typeof value.cause === 'object' ? value.cause : null;
  const causeMessage = cause && 'message' in cause && typeof cause.message === 'string' ? safeText(cause.message, 160) : undefined;
  const causeCode = cause && 'code' in cause && typeof cause.code === 'string' && /^[A-Za-z0-9_.:-]{1,80}$/.test(cause.code) ? cause.code : undefined;
  return { type: value.name.slice(0, 80), code, message: safeText(value.message, 240) || 'No diagnostic message was provided.',
    ...(causeCode ? { causeCode } : {}), ...(causeMessage ? { causeMessage } : {}) };
}
