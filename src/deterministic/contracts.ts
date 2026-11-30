import { Ajv2020 } from 'ajv/dist/2020.js';
import inspectorSchema from '../schemas/inspector-result.schema.json' with { type: 'json' };

export type InspectorId = 'clamav' | 'yara' | 'osv-scanner' | 'gitleaks' | 'retirejs' | 'semgrep' | 'covil-ast' | 'text';
export type InspectorStatus = 'completed' | 'partial' | 'failed' | 'skipped';

export interface InspectorDefinition {
  id: InspectorId;
  required: boolean;
  input: 'validated-files';
  operations: readonly string[];
  timeoutMs: number;
  maxOutputBytes: number;
  requiresNetwork: boolean;
  additionalAnalysis: boolean;
}

/** The registry controls ordering and capabilities; installed versions are evidence, not guesses. */
export const INSPECTORS: readonly InspectorDefinition[] = Object.freeze([
  { id: 'clamav', required: true, input: 'validated-files', operations: ['scan'], timeoutMs: 120_000, maxOutputBytes: 1024 * 1024, requiresNetwork: false, additionalAnalysis: true },
  { id: 'yara', required: true, input: 'validated-files', operations: ['scan'], timeoutMs: 120_000, maxOutputBytes: 1024 * 1024, requiresNetwork: false, additionalAnalysis: true },
  { id: 'osv-scanner', required: true, input: 'validated-files', operations: ['scan'], timeoutMs: 120_000, maxOutputBytes: 1024 * 1024, requiresNetwork: false, additionalAnalysis: true },
  { id: 'gitleaks', required: true, input: 'validated-files', operations: ['scan'], timeoutMs: 120_000, maxOutputBytes: 1024 * 1024, requiresNetwork: false, additionalAnalysis: true },
  { id: 'retirejs', required: true, input: 'validated-files', operations: ['scan'], timeoutMs: 120_000, maxOutputBytes: 1024 * 1024, requiresNetwork: false, additionalAnalysis: true },
  { id: 'semgrep', required: true, input: 'validated-files', operations: ['scan'], timeoutMs: 120_000, maxOutputBytes: 1024 * 1024, requiresNetwork: false, additionalAnalysis: true },
  { id: 'covil-ast', required: true, input: 'validated-files', operations: ['analyze'], timeoutMs: 120_000, maxOutputBytes: 1024 * 1024, requiresNetwork: false, additionalAnalysis: true },
  { id: 'text', required: true, input: 'validated-files', operations: ['analyze'], timeoutMs: 120_000, maxOutputBytes: 1024 * 1024, requiresNetwork: false, additionalAnalysis: false },
]);
for (const definition of INSPECTORS) { Object.freeze(definition.operations); Object.freeze(definition); }

export interface EvidenceReference { sha256: string; bytes: number; mediaType: string; private: true }
export interface NormalizedFinding { kind: string; value: string; location: { path: string; line?: number; column?: number }; declared?: boolean }
export interface InspectorResult {
  inspector: InspectorId;
  version: string;
  status: InspectorStatus;
  inputSha256: string;
  configurationSha256: string;
  rulesSha256: string;
  observedAt: string;
  durationMs: number;
  /** Sanitized operating-system process exit code when a scanner process ran. */
  exitCode?: number | null;
  findings: NormalizedFinding[];
  coverage: { examined: number; skipped: number; basis: 'tool-reported' | 'submitted-files' | 'unknown' };
  limitations: string[];
  evidence: EvidenceReference[];
}

const validateSchema = new Ajv2020({ strict: true }).compile(inspectorSchema);
export function isInspectorResult(value: unknown): value is InspectorResult {
  if (!validateSchema(value)) return false;
  const time = (value as unknown as InspectorResult).observedAt;
  const parsed = Date.parse(time);
  return Number.isFinite(parsed) && new Date(parsed).toISOString() === time;
}
