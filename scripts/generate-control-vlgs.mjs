import { createHash } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { dirname, join, resolve } from 'node:path';
import { CONTROL_KEY_ID, CONTROL_SPECS, controlArtifacts } from './control-vlgs.mjs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const destination = join(root, 'test', 'controls', 'vlgs');
const manifestPath = join(root, 'test', 'controls', 'manifest.json');
const check = process.argv.includes('--check');
if (process.argv.slice(2).some(arg => arg !== '--check')) throw new Error('usage: node scripts/generate-control-vlgs.mjs [--check]');

const artifacts = controlArtifacts();
const manifest = {
  schemaVersion: 'covil-inspect-control-vlgs-v1',
  generatedBy: 'scripts/control-vlgs.mjs',
  packageProfile: { sdp: '0.1', vlg: 'org.covil.runtime@0.1', signing: 'native SDP Ed25519 over exact integrity.json bytes' },
  fixedContracts: { gameSpecCommit: 'b13dc0741a31580273fbf719c8628bfa2a0ced99', sdpCoreCommit: 'b1a7afad141ad4447447c4317de9f5d60a6d9029' },
  testIdentity: { subjectId: 'subject:covil-inspect-control-test', keyId: CONTROL_KEY_ID, privateSeed: 'RFC 8032 test vector embedded only in the fixture generator; never use outside tests.' },
  safety: ['All code samples are inert source text and are never executed.', 'CTRL-006 is the standard EICAR test marker, not malware.', 'CTRL-009 contains a synthetic, non-valid test token.', 'CTRL-010 contains only an inert version comment, not vulnerable library code.', 'YARA test rule is synthetic and is not a production rule set.', 'CA status is controlled locally; no real CA lookup is made.'],
  controls: artifacts.map(({ spec, bytes }) => ({ id: spec.id, file: `vlgs/${spec.id}.vlg`, title: spec.title, sha256: createHash('sha256').update(bytes).digest('hex'), bytes: bytes.length, ingestion: spec.ingestion, expected: spec.expected })),
};
const manifestBytes = Buffer.from(`${JSON.stringify(manifest, null, 2)}\n`);

await mkdir(destination, { recursive: true });
let changed = false;
for (const { spec, bytes } of artifacts) {
  const file = join(destination, `${spec.id}.vlg`);
  if (check) {
    const existing = await readFile(file).catch(() => undefined);
    if (!existing?.equals(bytes)) { process.stderr.write(`${spec.id}: fixture differs from deterministic generator\n`); changed = true; }
  } else await writeFile(file, bytes, { mode: 0o644 });
}
if (check) {
  const existing = await readFile(manifestPath).catch(() => undefined);
  if (!existing?.equals(manifestBytes)) { process.stderr.write('test/controls/manifest.json differs from deterministic generator\n'); changed = true; }
  if (changed) process.exitCode = 1;
  else process.stdout.write(`Control fixture hashes verified: ${CONTROL_SPECS.length} VLGs.\n`);
} else {
  await writeFile(manifestPath, manifestBytes, { mode: 0o644 });
  process.stdout.write(`Generated ${artifacts.length} deterministic control VLGs under test/controls/vlgs.\n`);
}
