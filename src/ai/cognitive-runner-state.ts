export interface CognitiveCaseForSummary {
  state: string;
  method?: string;
  stageTrace?: Array<{ state: string; reason?: string; failureKind?: string }>;
}

export interface AvailableUsageBudget {
  reconcileInputUsage(tokens: number): void;
  recordOutput(tokens: number | undefined): void;
}

export interface AvailableUsageMetrics {
  inputTokensUsed?: number;
  outputTokensUsed?: number;
}

/** Reconcile only metrics the provider actually returned; missing values stay unknown. */
export function reconcileAvailableUsage(budget: AvailableUsageBudget, metrics: AvailableUsageMetrics): void {
  if (metrics.inputTokensUsed !== undefined) budget.reconcileInputUsage(metrics.inputTokensUsed);
  budget.recordOutput(metrics.outputTokensUsed);
}

function errorStatus(error: unknown): number | null {
  if (!error || typeof error !== 'object' || !('status' in error)) return null;
  const status = (error as { status?: unknown }).status;
  return typeof status === 'number' && Number.isInteger(status) ? status : null;
}

/** A Vertex INVALID_ARGUMENT is a shared request/configuration failure for the staged schemas. */
export function isSharedStructuralIncompatibility(error: unknown): boolean {
  if (errorStatus(error) !== 400) return false;
  const value = error as { code?: unknown; message?: unknown };
  const code = typeof value.code === 'string' ? value.code : '';
  const message = typeof value.message === 'string' ? value.message : '';
  return /\bINVALID_ARGUMENT\b/i.test(`${code} ${message}`);
}

export function stagedCaseState(hasOperationalFailure: boolean, screeningState: string): string {
  return hasOperationalFailure ? 'operational_failure' : screeningState;
}

export function summarizeCognitiveCases(results: CognitiveCaseForSummary[]) {
  const operationalFailureCases = results.filter(result => result.state === 'operational_failure').length;
  const operationalFailures = results.reduce((count, result) => {
    if (result.method !== 'procedural-staged') return count + (result.state === 'operational_failure' ? 1 : 0);
    const stages = result.stageTrace ?? [];
    const providerFailures = stages.filter(stage => stage.state === 'failed' && stage.failureKind === 'provider_operation').length;
    const aggregateTimeout = stages.some(stage => stage.state === 'omitted' && /^aggregate_timeout_before_(question|consolidation)$/.test(stage.reason ?? '')) ? 1 : 0;
    return count + providerFailures + aggregateTimeout;
  }, 0);
  return {
    total: results.length,
    screeningMatches: results.filter(result => result.state === 'screening_match').length,
    screeningDivergences: results.filter(result => result.state === 'screening_divergence').length,
    screeningsEvaluated: results.filter(result => result.state === 'screening_match' || result.state === 'screening_divergence').length,
    operationalFailures,
    operationalFailureCases,
    omittedQuestions: results.reduce((count, result) => count + (result.stageTrace ?? []).filter(stage => stage.state === 'omitted').length, 0),
  };
}
