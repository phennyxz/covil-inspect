import { performance } from 'node:perf_hooks';

/** Aggregate per-round bounds shared by database reads, version probes and scanner processes. */
export class InspectionBudget {
  readonly startedAt = performance.now();
  readonly deadlineSignal: AbortSignal;
  private configBytes = 0;
  private processes = 0;
  private metadataEntries = 0;

  constructor(readonly limits = { wallMs: 600_000, configReadBytes: 2 * 1024 * 1024 * 1024, processes: 16, configEntries: 20_000 }) {
    for (const value of Object.values(limits)) if (!Number.isSafeInteger(value) || value < 1) throw new TypeError('Invalid inspection budget');
    this.deadlineSignal = AbortSignal.timeout(limits.wallMs);
  }

  check(signal?: AbortSignal): void {
    if (signal?.aborted || this.deadlineSignal.aborted) throw new Error('inspection_budget_exceeded');
  }

  chargeConfigBytes(bytes: number, signal?: AbortSignal): void {
    this.check(signal);
    if (!Number.isSafeInteger(bytes) || bytes < 0 || bytes > this.limits.configReadBytes - this.configBytes) throw new RangeError('inspection_config_read_budget');
    this.configBytes += bytes;
  }

  claimMetadataEntry(signal?: AbortSignal): void {
    this.check(signal);
    if (++this.metadataEntries > this.limits.configEntries) throw new RangeError('inspection_config_metadata_budget');
  }

  claimProcess(signal?: AbortSignal): void {
    this.check(signal);
    if (++this.processes > this.limits.processes) throw new RangeError('inspection_process_budget');
  }

  snapshot() { return { elapsedMs: performance.now() - this.startedAt, configBytesRead: this.configBytes, processes: this.processes, configMetadataEntries: this.metadataEntries, limits: this.limits } as const; }
}
