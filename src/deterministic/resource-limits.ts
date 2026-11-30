import type { InspectorId } from './contracts.js';

export const EXECUTOR_NPROC_ENV = 'COVIL_EXECUTOR_NPROC';
export const EXECUTOR_NPROC_DEFAULT = 2048;
export const EXECUTOR_NPROC_MIN = 512;
export const EXECUTOR_NPROC_MAX = 8192;

const addressSpaceByInspector: Readonly<Record<Exclude<InspectorId, 'covil-ast' | 'text'>, number>> = Object.freeze({
  clamav: 2_147_483_648,
  yara: 2_147_483_648,
  'osv-scanner': 4_294_967_296,
  // Gitleaks 8.30.1 initializes wazero with a 4 GiB virtual allocation; exact 4 GiB is insufficient once process mappings are included.
  gitleaks: 8_589_934_592,
  retirejs: 8_589_934_592,
  semgrep: 4_294_967_296,
});

export interface ProcessResourceLimits {
  addressSpaceBytes: number;
  cpuSeconds: number;
  nproc: number;
}

export type ResourceLimitsResult = { valid: true; limits: ProcessResourceLimits } | { valid: false; reason: string };

/** Operator configuration is read once per invocation; package contents cannot affect it. */
export function processResourceLimits(
  inspector: Exclude<InspectorId, 'covil-ast' | 'text'>,
  phase: 'probe' | 'scan',
  env: NodeJS.ProcessEnv = process.env,
): ResourceLimitsResult {
  const configured = env[EXECUTOR_NPROC_ENV];
  let nproc = EXECUTOR_NPROC_DEFAULT;
  if (configured !== undefined) {
    if (!/^[0-9]+$/.test(configured)) return { valid: false, reason: `${EXECUTOR_NPROC_ENV} must be an integer` };
    nproc = Number(configured);
    if (!Number.isSafeInteger(nproc) || nproc < EXECUTOR_NPROC_MIN || nproc > EXECUTOR_NPROC_MAX) {
      return { valid: false, reason: `${EXECUTOR_NPROC_ENV} must be between ${EXECUTOR_NPROC_MIN} and ${EXECUTOR_NPROC_MAX}` };
    }
  }
  return {
    valid: true,
    limits: {
      addressSpaceBytes: addressSpaceByInspector[inspector],
      cpuSeconds: phase === 'probe' ? 10 : 120,
      nproc,
    },
  };
}
