import { createHash } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, open, readdir } from 'node:fs/promises';
import { join, relative, sep, isAbsolute } from 'node:path';
import { performance } from 'node:perf_hooks';
import type { InspectorResult, NormalizedFinding } from './contracts.js';
import { EvidenceStore } from './evidence-store.js';
import { runScan } from './executor.js';
import { withMaterializedFiles } from './materialize.js';
import type { InspectionBudget } from './budget.js';
import { probeVersion } from './version-probe.js';

export interface ExternalToolConfig {
  clamav?: { databaseDirectory: string; certificateDirectory: string };
  osv?: { databaseDirectory: string };
  gitleaks?: true;
  retirejs?: { databaseDirectory: string };
  semgrep?: { rulesFile: string; license: string };
}

const TOOL = {
  'osv-scanner': { version: '2.7.1', license: 'Apache-2.0', config: 'offline-local-db-v1' },
  gitleaks: { version: '8.30.1', license: 'MIT', config: 'built-in-rules-redact100-v1' },
  retirejs: { version: '6.1.2', license: 'Apache-2.0', config: 'local-jsrepository-json-verbose-v2' },
  semgrep: { version: '1.187.0', license: 'LGPL-2.1', config: 'local-rules-metrics-off-single-job-verbose-v2' },
} as const;
const EMPTY_HASH = createHash('sha256').update('not-configured').digest('hex');
const MAX_CONFIG_BYTES = 512 * 1024 * 1024;

type Parsed = { findings: NormalizedFinding[]; valid: boolean; examined?: number; skipped?: number };
type AdapterId = keyof typeof TOOL;
function safeText(value: unknown, max = 512): string { return typeof value === 'string' ? value.replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, max) : ''; }
function object(value: unknown): Record<string, unknown> | undefined { return value !== null && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : undefined; }
function parseJson(bytes: Buffer): unknown { try { return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)) as unknown; } catch { return undefined; } }
function pathValue(value: unknown, paths?: ReadonlySet<string>): string | undefined {
  let text = safeText(value, 65535);
  if (text.startsWith('/input/')) text = text.slice('/input/'.length);
  else if (text.startsWith('input/')) text = text.slice('input/'.length);
  if (!text || text.startsWith('/') || text.includes('\\') || text.includes('\n') || text.includes('\r')) return undefined;
  const path = text;
  if (!path || path.split('/').some(p => p === '' || p === '.' || p === '..') || (paths && !paths.has(path))) return undefined;
  return path;
}
function finding(kind: string, value: unknown, path: unknown, line?: unknown, column?: unknown, paths?: ReadonlySet<string>): NormalizedFinding | undefined {
  const normalizedPath = pathValue(path, paths), normalizedValue = safeText(value, 1024);
  if (!normalizedPath || !normalizedValue) return undefined;
  return { kind, value: normalizedValue, location: { path: normalizedPath,
    ...(Number.isSafeInteger(line) && (line as number) > 0 ? { line: line as number } : {}),
    ...(Number.isSafeInteger(column) && (column as number) > 0 ? { column: column as number } : {}) } };
}

export function parseOsvOutput(bytes: Buffer, paths?: ReadonlySet<string>): Parsed {
  const data = object(parseJson(bytes));
  if (!data || !Array.isArray(data.results) || (Array.isArray(data.errors) && data.errors.length > 0)) return { findings: [], valid: false };
  const findings: NormalizedFinding[] = [];
  for (const rawResult of data.results) {
    const result = object(rawResult), source = object(result?.source), sourcePath = source?.path;
    if (typeof sourcePath !== 'string' || !pathValue(sourcePath, paths)) return { findings, valid: false };
    const localPath = sourcePath.startsWith('/input/') ? sourcePath.slice('/input/'.length) : sourcePath;
    if (!Array.isArray(result?.packages)) return { findings, valid: false };
    for (const rawPackage of result.packages) {
      const pkg = object(rawPackage);
      if (!pkg || (pkg.vulnerabilities !== undefined && !Array.isArray(pkg.vulnerabilities))) return { findings, valid: false };
      if (pkg.vulnerabilities === undefined && (!object(pkg.package) || !['name','version','ecosystem'].every(key => typeof object(pkg.package)?.[key] === 'string' && Boolean(object(pkg.package)?.[key])))) return { findings, valid: false };
      for (const rawVulnerability of (pkg.vulnerabilities as unknown[] | undefined) ?? []) {
        const vulnerability = object(rawVulnerability);
        const item = finding('known-vulnerability', vulnerability?.id, localPath, undefined, undefined, paths);
        if (!item || findings.length >= 1024) return { findings, valid: false };
        findings.push(item);
      }
    }
  }
  return { findings, valid: true };
}

export function parseGitleaksOutput(bytes: Buffer, paths?: ReadonlySet<string>): Parsed {
  const sanitized = sanitizeGitleaksJson(bytes);
  if (!sanitized) return { findings: [], valid: false };
  const data = parseJson(sanitized);
  if (!Array.isArray(data)) return { findings: [], valid: false };
  const findings: NormalizedFinding[] = [];
  for (const raw of data) {
    const item = object(raw);
    // Never persist Secret/Match, even when a tool version unexpectedly ignores --redact.
    const ruleId = typeof item?.RuleID === 'string' && /^[A-Za-z0-9_.-]{1,128}$/.test(item.RuleID) ? item.RuleID : 'secret-indicator';
    const normalized = finding('secret-indicator', ruleId, item?.File, item?.StartLine, undefined, paths);
    if (!normalized || findings.length >= 1024) return { findings, valid: false };
    findings.push(normalized);
  }
  return { findings, valid: true };
}

export function gitleaksExitStatusConsistent(code: number | null, findings: number): boolean {
  return (code === 0 || code === 1) && Number.isSafeInteger(findings) && findings >= 0 && ((code === 1) === (findings > 0));
}

/** Copies JSON while replacing sensitive fields without decoding their values into JS strings. */
export function sanitizeGitleaksJson(bytes: Buffer): Buffer | undefined {
  const parts: Buffer[] = [];
  const sensitive = new Set(['secret', 'match', 'fingerprint']);
  let cursor = 0, nodes = 0;
  const whitespace = () => { while (cursor < bytes.length && [0x20, 0x09, 0x0a, 0x0d].includes(bytes[cursor]!)) cursor++; };
  const stringEnd = (start: number): number => {
    if (bytes[start] !== 0x22) throw new Error('json_string');
    for (let i = start + 1; i < bytes.length; i++) {
      if (bytes[i] === 0x5c) { i++; continue; }
      if (bytes[i] === 0x22) return i + 1;
      if (bytes[i]! < 0x20) throw new Error('json_control');
    }
    throw new Error('json_string');
  };
  const append = (start: number, end: number) => { parts.push(bytes.subarray(start, end)); };
  const parseString = (): string => {
    const start = cursor, end = stringEnd(start);
    const value = JSON.parse(bytes.subarray(start, end).toString('utf8')) as unknown;
    if (typeof value !== 'string') throw new Error('json_key');
    cursor = end;
    return value;
  };
  const value = (depth: number): void => {
    if (++nodes > 50_000 || depth > 64) throw new Error('json_limit');
    whitespace();
    const start = cursor, token = bytes[cursor];
    if (token === 0x7b) {
      append(cursor++, cursor);
      whitespace();
      if (bytes[cursor] === 0x7d) { append(cursor, ++cursor); return; }
      for (;;) {
        whitespace();
        const keyStart = cursor, key = parseString(), keyEnd = cursor;
        append(keyStart, keyEnd); whitespace();
        if (bytes[cursor++] !== 0x3a) throw new Error('json_colon');
        append(keyEnd, cursor); whitespace();
        if (sensitive.has(key.toLowerCase())) { skip(depth + 1); parts.push(Buffer.from('null')); }
        else value(depth + 1);
        whitespace();
        const delimiter = bytes[cursor++];
        if (delimiter === 0x7d) { append(cursor - 1, cursor); return; }
        if (delimiter !== 0x2c) throw new Error('json_object');
        append(cursor - 1, cursor);
      }
    }
    if (token === 0x5b) {
      append(cursor++, cursor); whitespace();
      if (bytes[cursor] === 0x5d) { append(cursor, ++cursor); return; }
      for (;;) {
        value(depth + 1); whitespace();
        const delimiter = bytes[cursor++];
        if (delimiter === 0x5d) { append(cursor - 1, cursor); return; }
        if (delimiter !== 0x2c) throw new Error('json_array');
        append(cursor - 1, cursor);
      }
    }
    if (token === 0x22) { const end = stringEnd(cursor); append(cursor, end); cursor = end; return; }
    while (cursor < bytes.length && ![0x20, 0x09, 0x0a, 0x0d, 0x2c, 0x5d, 0x7d].includes(bytes[cursor]!)) cursor++;
    if (cursor === start) throw new Error('json_value');
    append(start, cursor);
  };
  const skip = (depth: number): void => {
    if (depth > 64 || ++nodes > 50_000) throw new Error('json_limit');
    whitespace();
    const token = bytes[cursor];
    if (token === 0x22) { cursor = stringEnd(cursor); return; }
    if (token === 0x7b || token === 0x5b) {
      const objectValue = token === 0x7b, close = objectValue ? 0x7d : 0x5d;
      cursor++; whitespace();
      if (bytes[cursor] === close) { cursor++; return; }
      for (;;) {
        whitespace();
        if (objectValue) {
          cursor = stringEnd(cursor); whitespace();
          if (bytes[cursor++] !== 0x3a) throw new Error('json_colon');
        }
        skip(depth + 1); whitespace();
        const delimiter = bytes[cursor++];
        if (delimiter === close) return;
        if (delimiter !== 0x2c) throw new Error('json_container');
      }
    }
    const start = cursor;
    while (cursor < bytes.length && ![0x20, 0x09, 0x0a, 0x0d, 0x2c, 0x5d, 0x7d].includes(bytes[cursor]!)) cursor++;
    if (cursor === start) throw new Error('json_value');
  };
  try {
    value(0); whitespace();
    if (cursor !== bytes.length) return undefined;
    return Buffer.concat(parts);
  } catch { return undefined; }
}

export function parseRetireOutput(bytes: Buffer, paths?: ReadonlySet<string>): Parsed {
  const data = parseJson(bytes);
  const root = object(data), list = Array.isArray(data) ? data : root?.data;
  if (root && ((root.errors !== undefined && !Array.isArray(root.errors)) || (root.messages !== undefined && !Array.isArray(root.messages)) || (root.version !== undefined && typeof root.version !== 'string'))) return { findings: [], valid: false };
  if (Array.isArray(root?.errors) && root.errors.length > 0) return { findings: [], valid: false };
  if (!Array.isArray(list)) return { findings: [], valid: false };
  const findings: NormalizedFinding[] = [];
  for (const raw of list) {
    const item = object(raw);
    if (!item || !Array.isArray(item.results) || item.results.length === 0) return { findings, valid: false };
    const file = pathValue(item.file, paths);
    if (!file) return { findings, valid: false };
    for (const rawResult of item.results) {
      const result = object(rawResult);
      if (typeof result?.component !== 'string' || !result.component || typeof result.version !== 'string' || !result.version || typeof result.detection !== 'string' || !result.detection || (result.vulnerabilities !== undefined && !Array.isArray(result.vulnerabilities))) return { findings, valid: false };
      const vulnerabilities = (result.vulnerabilities as unknown[] | undefined) ?? [];
      for (const rawVulnerability of vulnerabilities) {
        const vulnerability = object(rawVulnerability), identifiers = object(vulnerability?.identifiers);
        if (!vulnerability) return { findings, valid: false };
        if (vulnerability.identifiers !== undefined && !identifiers) return { findings, valid: false };
        if (identifiers?.CVE !== undefined && (!Array.isArray(identifiers.CVE) || !identifiers.CVE.every(id => typeof id === 'string' && /^CVE-[0-9]{4}-[0-9]{4,}$/.test(id)))) return { findings, valid: false };
      }
      if (vulnerabilities.length === 0) continue;
      const normalized = finding('known-vulnerable-javascript-library', `${result.component}@${result.version}`, file, undefined, undefined, paths);
      if (!normalized || findings.length >= 1024) return { findings, valid: false };
      findings.push(normalized);
    }
  }
  return { findings, valid: true };
}

export function parseSemgrepOutput(bytes: Buffer, paths?: ReadonlySet<string>): Parsed {
  const data = object(parseJson(bytes));
  if (!data || !Array.isArray(data.results) || (Array.isArray(data.errors) && data.errors.length > 0)) return { findings: [], valid: false };
  const findings: NormalizedFinding[] = [];
  for (const raw of data.results) {
    const item = object(raw), start = object(item?.start);
    const normalized = finding('static-analysis-match', item?.check_id, item?.path, start?.line, start?.col, paths);
    if (!normalized || findings.length >= 1024) return { findings, valid: false };
    findings.push(normalized);
  }
  return { findings, valid: true };
}

async function hashConfigured(path: string, signal?: AbortSignal, budget?: InspectionBudget): Promise<string> {
  if (!isAbsolute(path)) throw new Error('configuration_path_not_absolute');
  const root = await lstat(path);
  if (root.isSymbolicLink()) throw new Error('configuration_symlink');
  const digest = createHash('sha256'); let total = 0, count = 0;
  async function visit(current: string, depth: number): Promise<void> {
    budget?.claimMetadataEntry(signal);
    if (signal?.aborted) throw new Error('cancelled');
    if (depth > 16 || ++count > 10000) throw new Error('configuration_metadata_limit');
    const info = await lstat(current);
    if (info.isSymbolicLink()) throw new Error('configuration_symlink');
    if (info.isDirectory()) {
      const entries = (await readdir(current)).sort();
      if (entries.length === 0) throw new Error('configuration_empty');
      for (const name of entries) await visit(join(current, name), depth + 1);
      return;
    }
    if (!info.isFile() || info.size > MAX_CONFIG_BYTES - total) throw new Error('configuration_size_limit');
    total += info.size;
    budget?.chargeConfigBytes(info.size, signal);
    const file = await open(current, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
      const before = await file.stat();
      if (!before.isFile() || before.size !== info.size) throw new Error('configuration_changed');
      digest.update(relative(path, current).split(sep).join('/') + '\0' + before.size + '\0');
      const buffer = Buffer.alloc(64 * 1024);
      for (let offset = 0; offset < before.size;) {
        if (signal?.aborted) throw new Error('cancelled');
        const { bytesRead } = await file.read(buffer, 0, Math.min(buffer.length, before.size - offset), offset);
        if (!bytesRead) throw new Error('configuration_truncated');
        digest.update(buffer.subarray(0, bytesRead)); offset += bytesRead;
      }
      const after = await file.stat();
      if (before.ino !== after.ino || before.size !== after.size || before.mtimeMs !== after.mtimeMs || before.ctimeMs !== after.ctimeMs) throw new Error('configuration_changed');
    } finally { await file.close(); }
  }
  await visit(path, 0);
  return digest.digest('hex');
}

async function readConfigFile(path: string, budget?: InspectionBudget, signal?: AbortSignal): Promise<Buffer> {
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const info = await file.stat();
    if (!info.isFile() || info.size < 1 || info.size > 1024 * 1024) throw new Error('rules_file_size_limit');
    budget?.chargeConfigBytes(info.size, signal);
    const bytes = Buffer.alloc(info.size);
    let offset = 0;
    while (offset < bytes.length) {
      const read = await file.read(bytes, offset, bytes.length - offset, offset);
      if (!read.bytesRead) throw new Error('rules_file_truncated');
      offset += read.bytesRead;
    }
    const after = await file.stat();
    if (after.ino !== info.ino || after.size !== info.size || after.mtimeMs !== info.mtimeMs || after.ctimeMs !== info.ctimeMs) throw new Error('rules_file_changed');
    return bytes;
  } finally { await file.close(); }
}

async function runAdapter(id: AdapterId, config: ExternalToolConfig, inputDirectory: string, paths: ReadonlySet<string>, inputSha256: string, store: EvidenceStore, signal?: AbortSignal, budget?: InspectionBudget): Promise<InspectorResult> {
  const start = performance.now(), observedAt = new Date().toISOString(), expected = TOOL[id];
  let version = 'unavailable', rulesSha256 = id === 'gitleaks' ? createHash('sha256').update('gitleaks-8.30.1-builtin-rules').digest('hex') : EMPTY_HASH;
  let exitCode: number | null | undefined;
  const configurationSha256 = createHash('sha256').update(JSON.stringify([expected.config, config])).digest('hex');
  const result = (status: InspectorResult['status'], limitations: string[], findings: NormalizedFinding[] = [], evidence: InspectorResult['evidence'] = []): InspectorResult => ({ inspector: id, version, status, inputSha256, configurationSha256, rulesSha256, observedAt, durationMs: performance.now() - start, ...(exitCode === undefined ? {} : { exitCode }), findings, coverage: { examined: 0, skipped: 0, basis: 'unknown' }, limitations: [...limitations, 'per_file_coverage_not_reported'], evidence });
  let databaseDirectory: string | undefined, rulesDirectory: string | undefined;
  try {
    if (id === 'osv-scanner') databaseDirectory = config.osv?.databaseDirectory;
    if (id === 'retirejs') databaseDirectory = config.retirejs?.databaseDirectory;
    if (id === 'semgrep') rulesDirectory = config.semgrep?.rulesFile;
    if ((id === 'osv-scanner' || id === 'retirejs') && !databaseDirectory) return result('failed', ['local_database_not_configured']);
    if (id === 'semgrep' && (!rulesDirectory || !/^[A-Za-z0-9.+-]{1,128}$/.test(config.semgrep?.license ?? ''))) return result('failed', ['local_rules_or_license_not_configured']);
    if (databaseDirectory) rulesSha256 = await hashConfigured(databaseDirectory, signal, budget);
    if (rulesDirectory) rulesSha256 = await hashConfigured(rulesDirectory, signal, budget);
    const probe = await probeVersion(id, signal, budget);
    if (probe.status !== 'completed') { exitCode = probe.exitCode; return result('failed', [`version_probe_${probe.reason}`]); }
    const text = probe.output.toString('utf8').trim();
    const actual = text.match(/[0-9]+[.][0-9]+[.][0-9]+/)?.[0];
    version = actual ?? 'unavailable';
    if (version !== expected.version) return result('failed', ['unsupported_tool_version']);
    const output = id === 'osv-scanner' ? await runScan({ kind: id, inputDirectory, databaseDirectory: databaseDirectory! }, signal, budget)
      : id === 'gitleaks' ? await runScan({ kind: id, inputDirectory }, signal, budget)
      : id === 'retirejs' ? await runScan({ kind: id, inputDirectory, databaseDirectory: databaseDirectory! }, signal, budget)
      : await withMaterializedFiles(new Map([['semgrep.yml', await readConfigFile(rulesDirectory!, budget, signal)]]), directory => runScan({ kind: id, inputDirectory, rulesDirectory: directory }, signal, budget), budget, signal);
    exitCode = output.code;
    // Gitleaks output contains secret material in some versions despite redaction options.
    const evidence = id === 'gitleaks' ? [] : [store.put(output.stdout, 'application/json'), ...(output.stderr.length ? [store.put(output.stderr, 'text/plain')] : [])];
    if (output.failure || ![0, 1].includes(output.code ?? -1)) {
      if (id === 'gitleaks') { output.stdout.fill(0); output.stderr.fill(0); }
      return result('failed', [output.diagnostic ?? output.failure ?? 'scan_failed'], [], evidence);
    }
    let parsed: Parsed;
    try {
      parsed = id === 'osv-scanner' ? parseOsvOutput(output.stdout, paths) : id === 'gitleaks' ? parseGitleaksOutput(output.stdout, paths)
        : id === 'retirejs' ? parseRetireOutput(output.stdout, paths) : parseSemgrepOutput(output.stdout, paths);
    } catch {
      if (id === 'gitleaks') { output.stdout.fill(0); output.stderr.fill(0); }
      return result('failed', ['invalid_tool_output'], [], evidence);
    }
    if (id === 'gitleaks') { output.stdout.fill(0); output.stderr.fill(0); }
    if (!parsed.valid) return result('failed', ['invalid_tool_output'], parsed.findings, evidence);
    if (id === 'gitleaks' && !gitleaksExitStatusConsistent(output.code, parsed.findings.length)) return result('failed', ['inconsistent_tool_exit_status'], [], evidence);
    const safeFindings = id === 'gitleaks' ? parsed.findings.map(f => ({ ...f, value: 'secret detected' })) : parsed.findings;
    const normalizedEvidence = id === 'gitleaks' ? [store.put(Buffer.from(JSON.stringify(safeFindings)), 'application/json')] : evidence;
    const changed = (databaseDirectory || rulesDirectory) ? await hashConfigured(databaseDirectory ?? rulesDirectory!, signal, budget) !== rulesSha256 : false;
    if (changed) return result('failed', ['configuration_changed_during_scan'], safeFindings, normalizedEvidence);
    return result('partial', ['tool_does_not_report_complete_file_coverage', ...(id === 'semgrep' ? ['rules_license_operator_declared'] : []), ...(id === 'osv-scanner' ? ['database_freshness_not_verified'] : []), ...(id === 'retirejs' ? ['database_freshness_not_verified'] : [])], safeFindings, normalizedEvidence);
  } catch (error) {
    return result('failed', [error instanceof Error && error.message === 'cancelled' ? 'cancelled' : 'tool_operational_failure']);
  }
}

export const inspectOsvScanner = (directory: string, paths: ReadonlySet<string>, sha: string, store: EvidenceStore, config: ExternalToolConfig, signal?: AbortSignal, budget?: InspectionBudget) => runAdapter('osv-scanner', config, directory, paths, sha, store, signal, budget);
export const inspectGitleaks = (directory: string, paths: ReadonlySet<string>, sha: string, store: EvidenceStore, config: ExternalToolConfig = { gitleaks: true }, signal?: AbortSignal, budget?: InspectionBudget) => runAdapter('gitleaks', config, directory, paths, sha, store, signal, budget);
export const inspectRetireJs = (directory: string, paths: ReadonlySet<string>, sha: string, store: EvidenceStore, config: ExternalToolConfig, signal?: AbortSignal, budget?: InspectionBudget) => runAdapter('retirejs', config, directory, paths, sha, store, signal, budget);
export const inspectSemgrep = (directory: string, paths: ReadonlySet<string>, sha: string, store: EvidenceStore, config: ExternalToolConfig, signal?: AbortSignal, budget?: InspectionBudget) => runAdapter('semgrep', config, directory, paths, sha, store, signal, budget);
