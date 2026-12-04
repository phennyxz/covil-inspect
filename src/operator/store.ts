import { createHash, createPublicKey, randomUUID } from 'node:crypto';
import { chmod, lstat, mkdir, open, readFile, readdir, rename, rm, unlink } from 'node:fs/promises';
import { homedir, hostname, userInfo } from 'node:os';
import { dirname, join, resolve } from 'node:path';

export type RunState = 'receiving' | 'processing' | 'completed' | 'partial' | 'failed' | 'interrupted';

export interface OperatorRunRecord {
  schemaVersion: 'covil.inspect.operator-run/1';
  id: string;
  createdAt: string;
  updatedAt: string;
  state: RunState;
  sourceName: string;
  remoteProcessingAuthorized: boolean;
  objectSha256: string | null;
  opinion: unknown | null;
  stages: Array<{ at: string; stage: string; state: string; code?: string; version?: string; durationMs?: number; findings?: number }>;
  inspectorSummaries: unknown[];
  evidence: Array<{ sha256: string; bytes: number; mediaType: string }>;
  privateSource?: unknown;
  failureCode?: string;
}

export interface OperatorSettings {
  caBaseUrl: string;
  remoteProcessingEnabled: boolean;
  vertexProject: string;
  vertexLocation: string;
  vertexModel: string;
  requestTimeoutMs: number;
  maxWallMs: number;
  maxInputTokens: number;
  maxOutputTokens: number;
  maxTotalOutputTokens: number;
  maxGenerationCalls: number;
  maxRetries: number;
  maxComplementaryAnalyses: number;
  maxContextBytes: number;
  maxEstimatedCostUsd: number;
  issuerId: string;
  issuerName: string;
  issuerPublicKeyPem: string;
  offlineTrustedPublicKeyPem: string;
  offlineTrustedSubjectId: string;
}

export interface OperatorVerificationRecord {
  schemaVersion: 'covil.inspect.operator-verification/1';
  id: string;
  createdAt: string;
  packageSha256: string;
  result: unknown;
  originalObjectProvided: boolean;
}

export interface OperatorSigningDraft {
  schemaVersion: 'covil.inspect.signing-draft/1';
  id: string;
  inspectionId: string;
  createdAt: string;
  keyId: string;
  publicKeyPem: string;
  issuerId: string;
  issuerName: string;
  state: 'awaiting_wallet_signature' | 'finalized';
}

export const DEFAULT_OPERATOR_SETTINGS: OperatorSettings = Object.freeze({
  remoteProcessingEnabled: false, caBaseUrl: '', vertexProject: '', vertexLocation: 'global', vertexModel: 'gemini-3.8-flash',
  requestTimeoutMs: 180_000, maxWallMs: 600_000, maxInputTokens: 19_000, maxOutputTokens: 8_192,
  maxTotalOutputTokens: 8_192, maxGenerationCalls: 1, maxRetries: 0, maxComplementaryAnalyses: 0,
  maxContextBytes: 384 * 1024, maxEstimatedCostUsd: 0.113, issuerId: '', issuerName: '',
  issuerPublicKeyPem: '', offlineTrustedPublicKeyPem: '', offlineTrustedSubjectId: '',
});

const runIdPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const shaPattern = /^[a-f0-9]{64}$/;

async function ensurePrivateDirectory(path: string): Promise<void> {
  const absolute = resolve(path);
  await mkdir(absolute, { recursive: true, mode: 0o700 });
  const info = await lstat(absolute);
  if (info.isSymbolicLink() || !info.isDirectory() || info.uid !== (typeof process.getuid === 'function' ? process.getuid() : userInfo().uid)) {
    throw new Error('operator_storage_directory_not_private');
  }
  if ((info.mode & 0o077) !== 0) await chmod(absolute, 0o700);
  const checked = await lstat(absolute);
  if (checked.isSymbolicLink() || (checked.mode & 0o077) !== 0) throw new Error('operator_storage_permissions_invalid');
}

async function atomicPrivateWrite(path: string, bytes: Uint8Array): Promise<void> {
  const temporary = `${path}.${randomUUID()}.tmp`;
  const handle = await open(temporary, 'wx', 0o600);
  try { await handle.writeFile(bytes); await handle.sync(); } finally { await handle.close(); }
  try { await rename(temporary, path); const directory = await open(dirname(path), 'r'); try { await directory.sync(); } finally { await directory.close(); } }
  catch (error) { await unlink(temporary).catch(() => undefined); throw error; }
}

export function defaultOperatorPaths(env: NodeJS.ProcessEnv = process.env) {
  const home = resolve(env.HOME || homedir());
  const dataRoot = resolve(env.XDG_DATA_HOME || join(home, '.local', 'share'), 'covil-inspect', 'operator');
  const configRoot = resolve(env.XDG_CONFIG_HOME || join(home, '.config'), 'covil-inspect');
  return { home, dataRoot, configRoot, quarantine: join(dataRoot, 'quarantine'), history: join(dataRoot, 'history'), evidence: join(dataRoot, 'evidence'), artifacts: join(dataRoot, 'artifacts'), settings: join(configRoot, 'settings.json') };
}

export class OperatorStore {
  readonly paths: ReturnType<typeof defaultOperatorPaths>;
  private initialization: Promise<void> | undefined;
  private lockOwned = false;
  private applicationClaimed = false;
  private readonly lockToken = randomUUID();
  constructor(paths = defaultOperatorPaths()) { this.paths = paths; }

  initialize(): Promise<void> {
    if (this.initialization) return this.initialization;
    const pending = this.initializeExclusive();
    this.initialization = pending.catch(error => { this.initialization = undefined; throw error; });
    return this.initialization;
  }

  private async initializeExclusive(): Promise<void> {
    await ensurePrivateDirectory(this.paths.dataRoot);
    await this.acquireInstanceLock();
    try {
      for (const directory of [this.paths.configRoot, this.paths.quarantine, this.paths.history, this.paths.evidence, this.paths.artifacts]) await ensurePrivateDirectory(directory);
      for (const name of await readdir(this.paths.history)) {
        if (!/^[0-9a-f-]{36}\.json$/.test(name)) continue;
        const id = name.slice(0, -5);
        if (!runIdPattern.test(id)) continue;
        try {
          const record = await this.getRun(id);
          if (record.state === 'receiving' || record.state === 'processing') {
            record.state = 'interrupted'; record.failureCode = 'operator_process_interrupted'; record.updatedAt = new Date().toISOString();
            record.stages.push({ at: record.updatedAt, stage: 'recovery', state: 'interrupted', code: record.failureCode });
            await this.saveRun(record);
          }
        } catch { /* A corrupt record remains available for manual diagnosis; it is never treated as completed. */ }
      }
    } catch (error) { await this.releaseInstanceLock(); throw error; }
  }

  private async acquireInstanceLock(): Promise<void> {
    const lockPath = join(this.paths.dataRoot, '.operator-instance-lock');
    for (let attempt = 0; attempt < 5; attempt++) {
      try {
        await mkdir(lockPath, { mode: 0o700 });
        const owner = { schemaVersion:'covil.inspect.operator-lock/1', pid:process.pid, hostname:hostname(), processStartToken:await readProcessStartToken(process.pid), token:this.lockToken, createdAt:new Date().toISOString() };
        const handle = await open(join(lockPath, 'owner.json'), 'wx', 0o600);
        try { await handle.writeFile(`${JSON.stringify(owner)}\n`); await handle.sync(); } finally { await handle.close(); }
        this.lockOwned = true;
        return;
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'EEXIST') {
          await rm(lockPath, { recursive:true, force:true }).catch(() => undefined);
          throw new Error('operator_lock_create_failed');
        }
      }
      const existing = await inspectInstanceLock(lockPath);
      if (existing === 'active') throw new Error('operator_already_running');
      if (existing === 'initializing') throw new Error('operator_lock_initializing');
      if (existing === 'invalid') throw new Error('operator_lock_invalid');
      const stalePath = `${lockPath}.stale-${randomUUID()}`;
      try { await rename(lockPath, stalePath); } catch (error) {
        if ((error as NodeJS.ErrnoException).code === 'ENOENT') continue;
        throw new Error('operator_lock_recovery_failed');
      }
      await rm(stalePath, { recursive:true, force:true });
    }
    throw new Error('operator_lock_contention');
  }

  private async releaseInstanceLock(): Promise<void> {
    if (!this.lockOwned) return;
    const lockPath = join(this.paths.dataRoot, '.operator-instance-lock');
    try {
      const owner = JSON.parse(await readFile(join(lockPath, 'owner.json'), 'utf8')) as { token?:unknown; pid?:unknown; hostname?:unknown };
      if (owner.token === this.lockToken && owner.pid === process.pid && owner.hostname === hostname()) await rm(lockPath, { recursive:true, force:true });
    } catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw new Error('operator_lock_release_failed'); }
    this.lockOwned = false;
  }

  async close(): Promise<void> {
    if (this.applicationClaimed) throw new Error('operator_application_active');
    if (this.initialization) await this.initialization.catch(() => undefined);
    await this.releaseInstanceLock();
    this.initialization = undefined;
  }

  claimApplication(): void {
    if (this.applicationClaimed) throw new Error('operator_application_already_started');
    if (!this.lockOwned) throw new Error('operator_storage_lock_required');
    this.applicationClaimed = true;
  }

  releaseApplication(): void { this.applicationClaimed = false; }

  async getSettings(): Promise<OperatorSettings> {
    try {
      const bytes = await readFile(this.paths.settings);
      const info = await lstat(this.paths.settings);
      if (info.isSymbolicLink() || !info.isFile() || (info.mode & 0o077) !== 0) throw new Error('operator_settings_permissions_invalid');
      const raw: unknown = JSON.parse(bytes.toString('utf8'));
      if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('operator_settings_invalid');
      const value = raw as Partial<OperatorSettings>;
      const allowed = Object.keys(DEFAULT_OPERATOR_SETTINGS);
      if (Object.keys(value).some(key => !allowed.includes(key))) throw new Error('operator_settings_unknown_field');
      const settings = { ...DEFAULT_OPERATOR_SETTINGS, ...value };
      if (typeof settings.remoteProcessingEnabled !== 'boolean') throw new Error('remote_processing_setting_invalid');
      for (const setting of Object.values(settings)) if (typeof setting === 'string' && /-----BEGIN [^-]*PRIVATE KEY-----/.test(setting)) throw new Error('private_key_not_allowed');
      validateEd25519PublicKeyPem(settings.issuerPublicKeyPem);
      validateEd25519PublicKeyPem(settings.offlineTrustedPublicKeyPem);
      return settings;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') return { ...DEFAULT_OPERATOR_SETTINGS };
      throw error;
    }
  }

  async saveSettings(value: OperatorSettings): Promise<void> {
    if (typeof value.remoteProcessingEnabled !== 'boolean') throw new Error('remote_processing_setting_invalid');
    for (const setting of Object.values(value)) if (typeof setting === 'string' && /-----BEGIN [^-]*PRIVATE KEY-----/.test(setting)) throw new Error('private_key_not_allowed');
    validateEd25519PublicKeyPem(value.issuerPublicKeyPem);
    validateEd25519PublicKeyPem(value.offlineTrustedPublicKeyPem);
    await ensurePrivateDirectory(this.paths.configRoot);
    await atomicPrivateWrite(this.paths.settings, Buffer.from(`${JSON.stringify(value, null, 2)}\n`));
  }

  newRun(sourceName: string, remoteProcessingAuthorized: boolean): OperatorRunRecord {
    const now = new Date().toISOString();
    return { schemaVersion: 'covil.inspect.operator-run/1', id: randomUUID(), createdAt: now, updatedAt: now,
      state: 'receiving', sourceName: safeDisplayName(sourceName), remoteProcessingAuthorized,
      objectSha256: null, opinion: null, stages: [{ at: now, stage: 'receive', state: 'started' }], inspectorSummaries: [], evidence: [] };
  }

  async saveRun(record: OperatorRunRecord): Promise<void> {
    if (!runIdPattern.test(record.id)) throw new TypeError('invalid_inspection_id');
    record.updatedAt = new Date().toISOString();
    await atomicPrivateWrite(join(this.paths.history, `${record.id}.json`), Buffer.from(`${JSON.stringify(record)}\n`));
  }

  async getRun(id: string): Promise<OperatorRunRecord> {
    if (!runIdPattern.test(id)) throw new TypeError('invalid_inspection_id');
    const path = join(this.paths.history, `${id}.json`);
    const info = await lstat(path);
    if (info.isSymbolicLink() || !info.isFile() || (info.mode & 0o077) !== 0) throw new Error('operator_record_permissions_invalid');
    const record: unknown = JSON.parse((await readFile(path)).toString('utf8'));
    if (!record || typeof record !== 'object' || (record as OperatorRunRecord).id !== id || (record as OperatorRunRecord).schemaVersion !== 'covil.inspect.operator-run/1') throw new Error('operator_record_invalid');
    return record as OperatorRunRecord;
  }

  async listRuns(): Promise<OperatorRunRecord[]> {
    const names = (await readdir(this.paths.history)).filter(name => /^[0-9a-f-]{36}\.json$/.test(name)).slice(0, 500);
    const rows: OperatorRunRecord[] = [];
    for (const name of names) { try { rows.push(await this.getRun(name.slice(0, -5))); } catch { /* Exclude malformed rows from normal history; never treat them as valid. */ } }
    return rows.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }

  async saveEvidence(runId: string, reference: { sha256: string; bytes: number; mediaType: string }, content: Buffer): Promise<void> {
    if (!runIdPattern.test(runId) || !shaPattern.test(reference.sha256) || reference.bytes !== content.length || createHash('sha256').update(content).digest('hex') !== reference.sha256) throw new Error('operator_evidence_integrity_failed');
    const directory = join(this.paths.evidence, runId);
    await ensurePrivateDirectory(directory);
    const path = join(directory, reference.sha256);
    try { await lstat(path); return; } catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error; }
    await atomicPrivateWrite(path, content);
  }

  async getEvidence(runId: string, sha256: string): Promise<Buffer> {
    if (!runIdPattern.test(runId) || !shaPattern.test(sha256)) throw new TypeError('invalid_evidence_reference');
    const path = join(this.paths.evidence, runId, sha256);
    const info = await lstat(path);
    if (info.isSymbolicLink() || !info.isFile() || (info.mode & 0o077) !== 0 || info.size > 8 * 1024 * 1024) throw new Error('operator_evidence_unavailable');
    const bytes = await readFile(path);
    if (createHash('sha256').update(bytes).digest('hex') !== sha256) throw new Error('operator_evidence_integrity_failed');
    return bytes;
  }

  async writeArtifact(runId: string, name: string, bytes: Buffer): Promise<string> {
    if (!runIdPattern.test(runId) || !/^[a-z0-9-]{1,64}\.(?:sdp|json)$/.test(name) || bytes.length > 64 * 1024 * 1024) throw new TypeError('invalid_operator_artifact');
    const directory = join(this.paths.artifacts, runId);
    await ensurePrivateDirectory(directory);
    const path = join(directory, name);
    await atomicPrivateWrite(path, bytes);
    return path;
  }

  async readArtifact(runId: string, name: string): Promise<Buffer> {
    if (!runIdPattern.test(runId) || !/^[a-z0-9-]{1,64}\.(?:sdp|json)$/.test(name)) throw new TypeError('invalid_operator_artifact');
    const path = join(this.paths.artifacts, runId, name);
    const info = await lstat(path);
    if (info.isSymbolicLink() || !info.isFile() || (info.mode & 0o077) !== 0 || info.size > 64 * 1024 * 1024) throw new Error('operator_artifact_unavailable');
    return readFile(path);
  }

  async saveVerification(record: OperatorVerificationRecord): Promise<void> {
    if (!runIdPattern.test(record.id)) throw new TypeError('invalid_verification_id');
    await atomicPrivateWrite(join(this.paths.history, `verification-${record.id}.json`), Buffer.from(`${JSON.stringify(record)}\n`));
  }

  async getVerification(id: string): Promise<OperatorVerificationRecord> {
    if (!runIdPattern.test(id)) throw new TypeError('invalid_verification_id');
    const path = join(this.paths.history, `verification-${id}.json`);
    const info = await lstat(path);
    if (info.isSymbolicLink() || !info.isFile() || (info.mode & 0o077) !== 0) throw new Error('operator_verification_permissions_invalid');
    const record = JSON.parse((await readFile(path)).toString('utf8')) as OperatorVerificationRecord;
    if (record.schemaVersion !== 'covil.inspect.operator-verification/1' || record.id !== id) throw new Error('operator_verification_record_invalid');
    return record;
  }

  async listVerifications(): Promise<OperatorVerificationRecord[]> {
    const names = (await readdir(this.paths.history)).filter(name => /^verification-[0-9a-f-]{36}\.json$/.test(name)).slice(0, 200);
    const rows: OperatorVerificationRecord[] = [];
    for (const name of names) { try { rows.push(await this.getVerification(name.slice(13, -5))); } catch { /* Ignore malformed records in the normal view. */ } }
    return rows.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }

  async saveDraft(record: OperatorSigningDraft): Promise<void> {
    if (!runIdPattern.test(record.id) || !runIdPattern.test(record.inspectionId)) throw new TypeError('invalid_signing_draft');
    await atomicPrivateWrite(join(this.paths.history, `draft-${record.id}.json`), Buffer.from(`${JSON.stringify(record)}\n`));
  }

  async getDraft(id: string): Promise<OperatorSigningDraft> {
    if (!runIdPattern.test(id)) throw new TypeError('invalid_signing_draft_id');
    const path = join(this.paths.history, `draft-${id}.json`);
    const info = await lstat(path);
    if (info.isSymbolicLink() || !info.isFile() || (info.mode & 0o077) !== 0) throw new Error('operator_draft_permissions_invalid');
    const record = JSON.parse((await readFile(path)).toString('utf8')) as OperatorSigningDraft;
    if (record.schemaVersion !== 'covil.inspect.signing-draft/1' || record.id !== id) throw new Error('operator_draft_invalid');
    return record;
  }
}

type ExistingLockState = 'active' | 'initializing' | 'stale' | 'invalid';

/** Raw hexadecimal is explicitly public key material, never a fingerprint. */
export function normalizeEd25519PublicKey(value: string): string {
  const input = value.trim();
  if (!input) return '';
  if (/-----BEGIN [^-]*PRIVATE KEY-----/.test(input)) throw new Error('private_key_not_allowed');
  let raw: Buffer | undefined;
  if (/^[0-9a-fA-F]{64}$/.test(input)) raw = Buffer.from(input, 'hex');
  else if (/^[A-Za-z0-9_-]{43}$/.test(input)) {
    raw = Buffer.from(input, 'base64url');
    if (raw.toString('base64url') !== input) throw new Error('public_key_invalid');
  }
  if (raw) return createPublicKey({key: Buffer.concat([Buffer.from('302a300506032b6570032100','hex'),raw]), format:'der',type:'spki'}).export({format:'pem',type:'spki'}).toString();
  validateEd25519PublicKeyPem(input);
  return createPublicKey(input).export({format:'pem',type:'spki'}).toString();
}

export function validateEd25519PublicKeyPem(pem: string): void {
  if (!pem) return;
  if (/-----BEGIN [^-]*PRIVATE KEY-----/.test(pem)) throw new Error('private_key_not_allowed');
  const normalized = pem.replaceAll('\r\n', '\n');
  const lines = normalized.endsWith('\n') ? normalized.slice(0, -1).split('\n') : normalized.split('\n');
  if (lines.length < 3 || lines[0] !== '-----BEGIN PUBLIC KEY-----' || lines.at(-1) !== '-----END PUBLIC KEY-----') throw new Error('public_key_pem_invalid');
  const encodedLines = lines.slice(1, -1);
  if (encodedLines.some(line => line.length < 1 || line.length > 64 || !/^[A-Za-z0-9+/]+={0,2}$/.test(line))) throw new Error('public_key_pem_invalid');
  const encoded = encodedLines.join('');
  const der = Buffer.from(encoded, 'base64');
  if (!der.length || der.toString('base64') !== encoded) throw new Error('public_key_pem_invalid');
  let key;
  try { key = createPublicKey(pem); } catch { throw new Error('public_key_invalid'); }
  if (key.type !== 'public') throw new Error('public_key_must_be_public');
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('public_key_must_be_ed25519');
}

async function inspectInstanceLock(path: string): Promise<ExistingLockState> {
  let directory;
  try { directory = await lstat(path); } catch (error) { if ((error as NodeJS.ErrnoException).code === 'ENOENT') return 'stale'; throw new Error('operator_lock_inspection_failed'); }
  if (directory.isSymbolicLink() || !directory.isDirectory() || directory.uid !== (typeof process.getuid === 'function' ? process.getuid() : userInfo().uid)) return 'invalid';
  let ownerInfo;
  try { ownerInfo = await lstat(join(path, 'owner.json')); } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') return 'invalid';
    return Date.now() - directory.mtimeMs > 15_000 ? 'stale' : 'initializing';
  }
  if (ownerInfo.isSymbolicLink() || !ownerInfo.isFile() || ownerInfo.size > 4096 || (ownerInfo.mode & 0o077) !== 0 || ownerInfo.uid !== directory.uid) return 'invalid';
  try {
    const owner = JSON.parse(await readFile(join(path, 'owner.json'), 'utf8')) as Record<string, unknown>;
    if (owner.schemaVersion !== 'covil.inspect.operator-lock/1' || !Number.isSafeInteger(owner.pid) || (owner.pid as number) < 1 || typeof owner.hostname !== 'string' || typeof owner.token !== 'string' || !/^[0-9a-f-]{36}$/.test(owner.token)) return 'invalid';
    if (owner.hostname !== hostname()) return 'active';
    const currentStartToken = await readProcessStartToken(owner.pid as number);
    if (typeof owner.processStartToken === 'string' && currentStartToken && owner.processStartToken !== currentStartToken) return 'stale';
    try { process.kill(owner.pid as number, 0); return 'active'; }
    catch (error) { return (error as NodeJS.ErrnoException).code === 'ESRCH' ? 'stale' : 'active'; }
  } catch { return 'invalid'; }
}

async function readProcessStartToken(pid: number): Promise<string | null> {
  if (!Number.isSafeInteger(pid) || pid < 1) return null;
  try {
    const stat = await readFile(`/proc/${pid}/stat`, 'utf8');
    const closing = stat.lastIndexOf(')');
    if (closing < 0) return null;
    const fields = stat.slice(closing + 1).trim().split(/\s+/);
    return fields[19] ?? null; // Linux procfs field 22, start time, disambiguates PID reuse.
  } catch { return null; }
}

export function safeDisplayName(value: string): string {
  const base = value.split(/[\\/]/).at(-1) ?? 'package.vlg';
  return base.replace(/[^A-Za-z0-9._ -]/g, '_').slice(0, 128) || 'package.vlg';
}

export function remoteProcessingAllowed(settings: OperatorSettings, policy = process.env.COVIL_HOM004_REMOTE_PROCESSING_AUTHORIZED): boolean {
  return policy === '1' || (policy === undefined && settings.remoteProcessingEnabled === true);
}
