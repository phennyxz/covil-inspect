export const VERTEX_SCHEMA_DIAGNOSTIC_LIMITS = Object.freeze({
  maxInputTokensPerCall: 7_000,
  maxOutputTokensPerCall: 4_096,
  maxBillableGenerationCalls: 7,
  maxWallMs: 15 * 60_000,
  requestTimeoutMs: 120_000,
  inputUsdPerMillionTokens: 1.5,
  outputUsdPerMillionTokens: 7.5,
  costMargin: 1.25,
  hardCostCapUsd: 0.37,
});

export function buildVertexSchemaDiagnosticPlan(model: string, location: string) {
  const limits = VERTEX_SCHEMA_DIAGNOSTIC_LIMITS;
  const maxReservedInputTokens = limits.maxInputTokensPerCall * limits.maxBillableGenerationCalls;
  const maxReservedOutputTokens = limits.maxOutputTokensPerCall * limits.maxBillableGenerationCalls;
  const estimate = (maxReservedInputTokens * limits.inputUsdPerMillionTokens + maxReservedOutputTokens * limits.outputUsdPerMillionTokens) / 1_000_000 * limits.costMargin;
  return {
    model, location, apiVersion: 'v1',
    maxBillableGenerationCalls: limits.maxBillableGenerationCalls,
    maxInputTokensPerCall: limits.maxInputTokensPerCall,
    maxOutputTokensPerCall: limits.maxOutputTokensPerCall,
    maxReservedInputTokens,
    maxReservedOutputTokens,
    maxWallMs: limits.maxWallMs,
    perTestTimeoutMs: limits.requestTimeoutMs,
    standardPriceUsdPerMillion: { input: limits.inputUsdPerMillionTokens, output: limits.outputUsdPerMillionTokens },
    conservativeCostEstimateUsd: Math.ceil(estimate * 10_000) / 10_000,
    hardCostCapUsd: limits.hardCostCapUsd,
    countTokensCalls: 'up to 7; documented as non-billable',
    retryCount: 0,
    focus: 'VTX-005 progressive schema projection; VTX-006 tool compatibility only after local-schema-valid VTX-005',
    schemaVariants: ['drop_maxItems_gte_30', 'drop_all_maxItems', 'drop_minItems', 'drop_numeric_bounds', 'drop_enums'],
    includesCognitiveCase: false,
    includesSyntheticDataOnly: true,
  };
}

export function requireVertexDiagnosticAuthorization(apply: boolean, explicitlyAuthorized: boolean): void {
  if (apply && !explicitlyAuthorized) throw new Error('explicit_operator_authorization_required');
  if (!apply && explicitlyAuthorized) return;
}

export function summarizeVertexDiagnosticUsage(rows: Array<{
  countTokensEstimate?: number | null;
  inputTokensReported?: number | null;
  candidatesTokensReported?: number | null;
  thinkingTokensReported?: number | null;
}>, modelRates: { inputUsdPerMillionTokens: number; outputUsdPerMillionTokens: number }) {
  const sumKnown = (key: 'countTokensEstimate' | 'inputTokensReported' | 'candidatesTokensReported' | 'thinkingTokensReported') =>
    rows.reduce((sum, row) => sum + (typeof row[key] === 'number' ? row[key]! : 0), 0);
  const inputsComplete = rows.length > 0 && rows.every(row => typeof row.inputTokensReported === 'number');
  const candidatesComplete = rows.length > 0 && rows.every(row => typeof row.candidatesTokensReported === 'number');
  const thinkingComplete = rows.length > 0 && rows.every(row => typeof row.thinkingTokensReported === 'number');
  const allOutputComplete = candidatesComplete && thinkingComplete;
  const inputTokensReported = inputsComplete ? sumKnown('inputTokensReported') : null;
  const candidatesTokensReported = candidatesComplete ? sumKnown('candidatesTokensReported') : null;
  const thinkingTokensKnown = sumKnown('thinkingTokensReported');
  const knownOutputLowerBound = candidatesTokensReported === null ? null : candidatesTokensReported + thinkingTokensKnown;
  const confirmedCostUsd = inputsComplete && allOutputComplete
    ? Number(((inputTokensReported! * modelRates.inputUsdPerMillionTokens +
      (sumKnown('candidatesTokensReported') + sumKnown('thinkingTokensReported')) * modelRates.outputUsdPerMillionTokens) / 1_000_000).toFixed(8)) : null;
  const lowerBoundCostUsd = inputsComplete && knownOutputLowerBound !== null
    ? Number(((inputTokensReported! * modelRates.inputUsdPerMillionTokens + knownOutputLowerBound * modelRates.outputUsdPerMillionTokens) / 1_000_000).toFixed(8)) : null;
  return {
    countTokensEstimate: rows.every(row => typeof row.countTokensEstimate === 'number') ? sumKnown('countTokensEstimate') : null,
    inputTokensReported, inputMetricCoverage: inputsComplete ? 'complete' : 'incomplete',
    candidatesTokensReported, thinkingTokensReported: thinkingComplete ? thinkingTokensKnown : null,
    thinkingTokensKnown, outputMetricCoverage: allOutputComplete ? 'complete' : 'incomplete',
    outputTokensReported: allOutputComplete ? sumKnown('candidatesTokensReported') + sumKnown('thinkingTokensReported') : null,
    confirmedCostUsd, knownMetricCostLowerBoundUsd: lowerBoundCostUsd,
  };
}
