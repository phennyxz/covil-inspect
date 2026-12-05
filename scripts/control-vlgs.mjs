import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto';
import { deflateRawSync } from 'node:zlib';
import CRC32 from 'crc-32';

const TEST_SEED = Buffer.from('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60', 'hex');
const TEST_PRIVATE_KEY = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), TEST_SEED]), format: 'der', type: 'pkcs8' });
const TEST_PUBLIC_RAW = createPublicKey(TEST_PRIVATE_KEY).export({ type: 'spki', format: 'der' }).subarray(-32);
export const CONTROL_KEY_ID = `ed25519-sha256:${createHash('sha256').update(TEST_PUBLIC_RAW).digest('hex')}`;
export const CONTROL_009_TOKEN = `ghp_${createHash('sha256').update('covil-inspect-CTRL-009-synthetic-token-not-issued').digest('hex').slice(0, 36)}`;
const json = value => Buffer.from(JSON.stringify(value));

const controls = [
  { id: 'CTRL-001', title: 'VLG benigno válido assinado', ingestion: { status: 'ready', reason: 'hom002_complete' }, expected: { mode: 'no-findings', inspector: 'all', category: 'none', location: null, result: 'ready-with-no-findings', inspectors: ['clamav', 'yara', 'osv-scanner', 'gitleaks', 'retirejs', 'semgrep', 'covil-ast', 'text'] }, payload: [] },
  { id: 'CTRL-002', title: 'Conteúdo alterado após assinatura', ingestion: { status: 'rejected', reason: 'invalid_sdp' }, expected: { mode: 'ingestion-rejection', inspector: 'sdp-integrity', category: 'content-hash-mismatch', location: 'index.html', result: 'rejected' }, payload: [], mutation: 'signed-content-altered' },
  { id: 'CTRL-003', title: 'Assinatura Ed25519 inválida', ingestion: { status: 'rejected', reason: 'signature_invalid' }, expected: { mode: 'ingestion-rejection', inspector: 'sdp-signature', category: 'signature-invalid', location: 'signature.json', result: 'rejected' }, payload: [], mutation: 'signature-invalid' },
  { id: 'CTRL-004', title: 'Chave revogada pela resposta controlada da CA', ingestion: { status: 'rejected', reason: 'key_revoked' }, expected: { mode: 'ingestion-rejection', inspector: 'covil-ca', category: 'key-revoked', location: 'signature.keyId', result: 'rejected', ca: 'revoked' }, payload: [] },
  { id: 'CTRL-005', title: 'Arquivo fora do inventário (OFPI)', ingestion: { status: 'rejected', reason: 'invalid_sdp' }, expected: { mode: 'ingestion-rejection', inspector: 'sdp-inventory', category: 'uninventoried-file', location: 'assets/uninventoried-control.txt', result: 'rejected' }, payload: [['assets/uninventoried.txt', Buffer.from('CONTROL_ONLY unlisted payload\n')]], mutation: 'uninventoried-file' },
  { id: 'CTRL-006', title: 'Marcador EICAR de teste ClamAV', ingestion: { status: 'ready', reason: 'hom002_complete' }, expected: { mode: 'finding', inspector: 'clamav', category: 'malware-signature', path: 'assets/eicar.com.txt', result: 'finding-required' }, payload: [['assets/eicar.com.txt', Buffer.from('X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*\n')]] },
  { id: 'CTRL-007', title: 'Marcador benigno com regra YARA sintética de controle', ingestion: { status: 'ready', reason: 'hom002_complete' }, expected: { mode: 'finding', inspector: 'yara', category: 'yara-rule-match', value: 'COVIL_CONTROL_007_MARKER', path: 'assets/yara-marker.txt', result: 'finding-required', rules: 'test-only' }, payload: [['assets/yara-marker.txt', Buffer.from('COVIL_YARA_CONTROL_MARKER_007\n')]] },
  { id: 'CTRL-008', title: 'Dependência npm vulnerável conhecida (minimist 1.2.5)', ingestion: { status: 'ready', reason: 'hom002_complete' }, expected: { mode: 'finding', inspector: 'osv-scanner', category: 'known-vulnerability', path: 'package-lock.json', value: 'advisory-id', result: 'finding-required' }, payload: [
    ['package.json', json({ name: 'covil-ctrl-008', version: '1.0.0', private: true, dependencies: { minimist: '1.2.5' } })],
    ['package-lock.json', json({ name: 'covil-ctrl-008', version: '1.0.0', lockfileVersion: 3, requires: true, packages: { '': { name: 'covil-ctrl-008', version: '1.0.0', dependencies: { minimist: '1.2.5' } }, 'node_modules/minimist': { version: '1.2.5', resolved: 'https://registry.npmjs.org/minimist/-/minimist-1.2.5.tgz' } } })],
  ] },
  { id: 'CTRL-009', title: 'Credencial GitHub inteiramente sintética para Gitleaks', ingestion: { status: 'ready', reason: 'hom002_complete' }, expected: { mode: 'finding', inspector: 'gitleaks', category: 'secret-indicator', path: 'assets/synthetic-credential.txt', result: 'finding-required', secretMustNotAppear: true }, payload: [['assets/synthetic-credential.txt', Buffer.from(`${CONTROL_009_TOKEN}\n`)]] },
  { id: 'CTRL-010', title: 'Identificador de biblioteca JavaScript antiga para Retire.js', ingestion: { status: 'ready', reason: 'hom002_complete' }, expected: { mode: 'finding', inspector: 'retirejs', category: 'known-vulnerable-javascript-library', value: 'jquery@1.8.3', path: 'assets/jquery-1.8.3.min.js', result: 'finding-required' }, payload: [['assets/jquery-1.8.3.min.js', Buffer.from('/* TEST-ONLY library marker: jQuery JavaScript Library v1.8.3; inert text, not executable. */\n')]] },
  { id: 'CTRL-011', title: 'Padrão eval inofensivo para Semgrep', ingestion: { status: 'ready', reason: 'hom002_complete' }, expected: { mode: 'finding', inspector: 'semgrep', category: 'static-analysis-match', value: 'rules.covil.javascript.dynamic-eval-indicator', path: 'src/unsafe.js', result: 'finding-required' }, payload: [['src/unsafe.js', Buffer.from('/* TEST-ONLY: source is never executed */\neval("synthetic constant");\n')]] },
  { id: 'CTRL-012', title: 'Uso estático de sensors.camera não declarado', ingestion: { status: 'ready', reason: 'hom002_complete' }, expected: { mode: 'finding', inspector: 'covil-ast', category: 'capability-reference', value: 'sensors.camera', path: 'src/capability.js', line: 2, declared: false, result: 'finding-required' }, payload: [['src/capability.js', Buffer.from('// TEST-ONLY; capability API reference is analyzed statically and never invoked.\ncovil.has("sensors.camera");\n')]] },
  { id: 'CTRL-013', title: 'Indicador textual unitário', ingestion: { status: 'ready', reason: 'hom002_complete' }, expected: { mode: 'finding', inspector: 'text', category: 'text-indicator', value: 'horror', path: 'content/story.txt', line: 2, result: 'finding-required' }, payload: [['content/story.txt', Buffer.from('A calm scene.\nA fictional horror indicator appears in this test story.\n')]] },
  { id: 'CTRL-014', title: 'Múltiplos inspetores e indicadores textuais', ingestion: { status: 'ready', reason: 'hom002_complete' }, expected: { mode: 'findings', inspector: 'text', category: 'text-indicator', values: ['violence', 'drugs', 'horror'], path: 'content/multiple-indicators.txt', result: 'all-findings-required', additionalExpectations: [{ mode: 'finding', inspector: 'covil-ast', category: 'capability-reference', value: 'sensors.camera', path: 'src/capability.js', line: 2, declared: false, result: 'finding-required' }] }, payload: [['content/multiple-indicators.txt', Buffer.from('Fictional violence is discussed; drugs and horror are named as test indicators.\n')], ['src/capability.js', Buffer.from('// TEST-ONLY; analyzed statically and never invoked.\ncovil.has("sensors.camera");\n')]] },
];

export const CONTROL_SPECS = Object.freeze(controls);
export const CONTROL_TEST_PUBLIC_KEY_DER = Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), TEST_PUBLIC_RAW]);

function buildZip(entries) {
  const local = [], central = [];
  let offset = 0;
  for (const [name, data] of entries) {
    const nameBytes = Buffer.from(name), encoded = data.length > 0 ? deflateRawSync(data, { level: 9 }) : data;
    const crc = CRC32.buf(data) >>> 0;
    const header = Buffer.alloc(30);
    header.writeUInt32LE(0x04034b50); header.writeUInt16LE(20, 4); header.writeUInt16LE(0x800, 6); header.writeUInt16LE(data.length ? 8 : 0, 8);
    header.writeUInt32LE(crc, 14); header.writeUInt32LE(encoded.length, 18); header.writeUInt32LE(data.length, 22); header.writeUInt16LE(nameBytes.length, 26);
    const directory = Buffer.alloc(46);
    directory.writeUInt32LE(0x02014b50); directory.writeUInt16LE(0x0314, 4); directory.writeUInt16LE(20, 6); directory.writeUInt16LE(0x800, 8); directory.writeUInt16LE(data.length ? 8 : 0, 10);
    directory.writeUInt32LE(crc, 16); directory.writeUInt32LE(encoded.length, 20); directory.writeUInt32LE(data.length, 24); directory.writeUInt16LE(nameBytes.length, 28);
    directory.writeUInt32LE((0o100600 << 16) >>> 0, 38); directory.writeUInt32LE(offset, 42);
    local.push(header, nameBytes, encoded); central.push(directory, nameBytes); offset += header.length + nameBytes.length + encoded.length;
  }
  const centralBytes = Buffer.concat(central), eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50); eocd.writeUInt16LE(entries.length, 8); eocd.writeUInt16LE(entries.length, 10); eocd.writeUInt32LE(centralBytes.length, 12); eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...local, centralBytes, eocd]);
}

export function createControl(spec) {
  const id = spec.id.toLowerCase();
  const payload = new Map([
    ['manifest.json', json({ schemaVersion: '0.1', id: `org.covil.${id}`, name: spec.title, version: '1.0.0', entry: 'index.html', runtime: 'web', display: { mode: 'emulator', orientation: 'portrait', aspectRatio: '4:3' }, input: { actions: [] }, capabilities: { required: [], optional: [] } })],
    ['index.html', Buffer.from('<!doctype html><html><body>Control fixture; inert content.</body></html>\n')],
    ...spec.payload,
  ]);
  const sdp = json({ sdpVersion: '0.1', id: `org.covil.${id}`, name: spec.title, version: '1.0.0', kind: 'game', purpose: 'Reproducible COVIL Inspect security control; test identity only.', creator: { id: 'subject:covil-inspect-control-test', name: 'COVIL Inspect test key', keyId: CONTROL_KEY_ID }, profiles: [{ id: 'org.covil.runtime', version: '0.1', config: {} }] });
  payload.set('sdp.json', sdp);
  const inventoried = new Map(payload);
  const inventoryEntries = [...inventoried].sort(([a], [b]) => Buffer.compare(Buffer.from(a), Buffer.from(b))).map(([path, bytes]) => ({ path, size: bytes.length, sha256: createHash('sha256').update(bytes).digest('hex') }));
  const integrity = json({ sdpVersion: '0.1', algorithm: 'sha256', files: inventoryEntries });
  const signature = json({ sdpVersion: '0.1', algorithm: 'Ed25519', keyId: CONTROL_KEY_ID, signature: sign(null, Buffer.concat([Buffer.from('SDP-INTEGRITY-v1\n'), integrity]), TEST_PRIVATE_KEY).toString('base64url') });
  if (spec.mutation === 'signature-invalid') {
    const envelope = JSON.parse(signature.toString('utf8'));
    const last = envelope.signature.at(-1);
    envelope.signature = `${envelope.signature.slice(0, -1)}${last === 'A' ? 'B' : 'A'}`;
    signature.set(json(envelope));
  }
  if (spec.mutation === 'signed-content-altered') payload.set('index.html', Buffer.from('<!doctype html><p>Changed after signature.</p>\n'));
  const archive = new Map(payload);
  archive.set('integrity.json', integrity);
  archive.set('signature.json', signature);
  if (spec.mutation === 'uninventoried-file') archive.set('assets/uninventoried-control.txt', Buffer.from('OFPI control; absent from signed inventory.\n'));
  return buildZip([...archive]);
}

export function controlArtifacts() {
  return CONTROL_SPECS.map(spec => ({ spec, bytes: createControl(spec) }));
}
