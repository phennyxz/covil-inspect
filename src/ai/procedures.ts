import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { LocalRound } from '../deterministic/local-round.js';

const resourceRoot = join(dirname(fileURLToPath(import.meta.url)), 'resources');
const sha256 = (content: string): string => createHash('sha256').update(content).digest('hex');
interface CatalogEntry { id: string; version: string; file: string; applicability: 'mandatory' | 'conditional'; }
const manifest = JSON.parse(readFileSync(join(resourceRoot, 'procedures/manifest.json'), 'utf8')) as { catalogVersion: string; procedures: CatalogEntry[] };
const checksums = JSON.parse(readFileSync(join(resourceRoot, 'procedures/checksums.json'), 'utf8')) as Record<string, string>;
const institutionalInstructions = readFileSync(join(resourceRoot, 'AGENTS.md'), 'utf8');
const loaded = manifest.procedures.map(item => ({ ...item, content: readFileSync(join(resourceRoot, 'procedures', item.file), 'utf8') }));

export interface ProcedureDecision { id: string; version: string; applicability: 'mandatory' | 'conditional'; state: 'selected' | 'omitted'; reason: string; sha256: string; groupId: string | null; }
export interface ProcedurePlan { catalogVersion: string; instructionsVersion: string; instructionsSha256: string; instructions: string; procedures: Array<ProcedureDecision & { content?: string }>; groups: Array<{ id: string; procedureIds: string[] }> }

export function loadInstitutionalInstructions(): { version: string; sha256: string; content: string } {
  return { version: 'covil-ai-inspector-instructions/1.0', sha256: sha256(institutionalInstructions), content: institutionalInstructions };
}

export function selectProcedures(round: LocalRound): ProcedurePlan {
  const paths = [...round.validatedFiles.keys()];
  const hasCode = paths.some(path => /\.(?:js|mjs|cjs|ts|tsx|jsx|py|go|rs|java|kt|c|cc|cpp|h|hpp|php|rb|swift|sh|html?)$/i.test(path));
  const hasDependency = paths.some(path => /(?:package(?:-lock)?\.json|yarn\.lock|pnpm-lock\.yaml|Cargo\.(?:toml|lock)|go\.(?:mod|sum)|requirements\.txt|Pipfile\.lock|pom\.xml|build\.gradle|composer\.(?:json|lock))/i.test(path));
  const networkSignal = round.results.some(result => result.findings.some(finding => /network|url|http|socket|fetch|websocket|sendbeacon|eventsource/i.test(`${finding.kind} ${finding.value}`)))
    || /network|https?|wss?|fetch\s*\(|websocket|xmlhttprequest|eventsource|sendbeacon|axios|(?:node:)?(?:http|https|net|tls)|socket/i.test(round.validatedFiles.get('manifest.json')?.toString('utf8') ?? '')
    || [...round.validatedFiles].some(([path, bytes]) => /\.(?:js|mjs|cjs|ts|tsx|jsx|py|go|rs|java|kt|c|cc|cpp|h|hpp|php|rb|swift)$/i.test(path)
      && /\b(?:fetch\s*\(|WebSocket\b|XMLHttpRequest\b|EventSource\b|sendBeacon\s*\(|axios\s*\(|(?:node:)?(?:http|https|net|tls)\b|socket\b|https?:\/\/|wss?:\/\/)/i.test(bytes.toString('utf8')));
  const dependencySignal = hasDependency || round.results.some(result => ['osv-scanner', 'retirejs'].includes(result.inspector) && (result.findings.length > 0 || result.coverage.examined > 0));
  const selected = new Set(['general-analysis', 'capability-analysis', 'behavioral-analysis', 'secret-analysis', 'age-rating', 'consolidation']);
  const reasons = new Map<string, string>([
    ['general-analysis', 'required_for_each_inspection'], ['capability-analysis', 'required_to_contextualize_declared_capabilities'],
    ['behavioral-analysis', 'required_to_compare_declared_purpose_and_implementation'], ['secret-analysis', 'required_privacy_and_secret_context'],
    ['age-rating', 'required_to_record_indicators_or_insufficient_context'], ['consolidation', 'required_to_preserve_cross-inspector_evidence'],
  ]);
  if (hasCode) { for (const id of ['data-flow', 'code-obfuscation']) selected.add(id); reasons.set('data-flow', 'source_files_present'); reasons.set('code-obfuscation', 'source_files_present'); }
  if (networkSignal) { selected.add('network-access'); reasons.set('network-access', 'network_capability_finding_or_source_indicator_present'); }
  if (dependencySignal) { selected.add('dependency-analysis'); reasons.set('dependency-analysis', 'dependency_manifest_or_inspector_coverage_present'); }
  const groupId = 'group-001';
  const procedures = loaded.map(item => {
    const include = selected.has(item.id);
    return { id: item.id, version: item.version, applicability: item.applicability, state: include ? 'selected' as const : 'omitted' as const,
      reason: reasons.get(item.id) ?? (item.id === 'network-access' ? 'no_network_signal_in_available_inputs' : item.id === 'dependency-analysis' ? 'no_dependency_inventory_or_coverage' : 'no_source_code_available'),
      sha256: sha256(item.content), groupId: include ? groupId : null, ...(include ? { content: item.content } : {}) };
  });
  return { catalogVersion: manifest.catalogVersion, instructionsVersion: 'covil-ai-inspector-instructions/1.0', instructionsSha256: sha256(institutionalInstructions),
    instructions: institutionalInstructions, procedures, groups: [{ id: groupId, procedureIds: procedures.filter(item => item.state === 'selected').map(item => item.id) }] };
}

export function verifyProcedureResources(): boolean {
  const files = [
    ['src/ai/resources/AGENTS.md', institutionalInstructions],
    ['src/ai/resources/procedures/manifest.json', readFileSync(join(resourceRoot, 'procedures/manifest.json'), 'utf8')],
    ...loaded.map(item => [`src/ai/resources/procedures/${item.file}`, item.content] as const),
  ];
  return Boolean(institutionalInstructions.trim()) && loaded.length === 10 && loaded.every(item => item.content.startsWith(`# ${item.id} — v${item.version}`))
    && manifest.procedures.every(item => !item.file.includes('..')) && files.every(([path, content]) => checksums[path] === sha256(content));
}

if (!verifyProcedureResources()) throw new Error('institutional_procedure_resource_integrity_failed');
