import { strict as assert } from 'node:assert';
import { access, cp, mkdir, mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { request as httpRequest } from 'node:http';
import { execFileSync } from 'node:child_process';
import { createPrivateKey, createPublicKey, generateKeyPairSync, randomUUID } from 'node:crypto';
import { hostname, tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { createOperatorApplication } from '../src/operator/http.js';
import { OperatorStore } from '../src/operator/store.js';
import { readScannerEnvironment, inspectorDiagnostic, type OperatorProgress, type OperatorRuntime } from '../src/operator/runtime.js';
import type { InspectorResult } from '../src/deterministic/contracts.js';
import { ingest } from '../src/ingest.js';
import { consolidateOpinion } from '../src/hom005.js';
import { createEd25519Signer, emitOpinionPackage, verifyOpinionPackage } from '../src/hom006.js';
import { readZip } from '../src/zip.js';

const signingSeed = Buffer.from('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60', 'hex');
const signingPrivateKey = createPrivateKey({ key:Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), signingSeed]), format:'der', type:'pkcs8' });
const signingPublicKey = createPublicKey(signingPrivateKey);

test('environment diagnostic separates tool availability, version, configuration provenance and untested operation', () => {
  const output = [
    'ClamAV: instalado e executável (ClamAV 1.5.4); operacional: não testado',
    'ClamAV: snapshot local encontrado; data de atualização e scan operacional não testados',
    'ClamAV: proveniência e tamanhos conferem; hashes completos serão conferidos antes da rodada operacional',
    'YARA: instalado, mas consulta de versão falhou; operacional: não testado',
    'YARA: regras não configuradas ou inacessíveis',
  ].join('\n');
  assert.deepEqual(inspectorDiagnostic(output, 'clamav'), {
    id:'clamav', availability:'available', version:'ClamAV 1.5.4', configuration:'provenance_verified',
    operational:'not_tested_by_diagnosis',
    limitations:['ClamAV: instalado e executável (ClamAV 1.5.4); operacional: não testado','ClamAV: snapshot local encontrado; data de atualização e scan operacional não testados'],
    checks:[
      'ClamAV: instalado e executável (ClamAV 1.5.4); operacional: não testado',
      'ClamAV: snapshot local encontrado; data de atualização e scan operacional não testados',
      'ClamAV: proveniência e tamanhos conferem; hashes completos serão conferidos antes da rodada operacional',
    ],
  });
  const yara = inspectorDiagnostic(output, 'yara');
  assert.equal(yara.availability, 'version_probe_failed');
  assert.equal(yara.configuration, 'incomplete_or_unavailable');
  assert.equal(yara.version, null);
  const ast = inspectorDiagnostic('', 'covil-ast');
  assert.equal(ast.availability, 'bundled');
  assert.equal(ast.operational, 'not_tested_by_diagnosis');
});

async function setup() {
  const home = await mkdtemp(join(tmpdir(), 'covil-operator-'));
  const dataRoot = join(home, 'data', 'operator'); const configRoot = join(home, 'config', 'covil-inspect');
  const store = new OperatorStore({ home, dataRoot, configRoot, quarantine:join(dataRoot,'quarantine'), history:join(dataRoot,'history'),
    evidence:join(dataRoot,'evidence'), artifacts:join(dataRoot,'artifacts'), settings:join(configRoot,'settings.json') });
  await store.initialize();
  const runtime = { async diagnose() { return { local:true, paidCalls:0 }; } } as unknown as OperatorRuntime;
  const app = await createOperatorApplication({ store, runtime });
  return { home, store, app };
}

test('desktop HTTP app binds IPv4 loopback, serves the four main actions, and requires its local session token', async () => {
  const f = await setup();
  try {
    assert.match(f.app.url, /^http:\/\/127\.0\.0\.1:/);
    const page = await fetch(f.app.url);
    assert.equal(page.status, 200);
    const html = await page.text();
    for (const id of ['newInspection','history','verify','settings']) assert.match(html, new RegExp(`data-t="${id}"`));
    assert.match(page.headers.get('content-security-policy') ?? '', /default-src 'none'/);
    const manual = await fetch(`${f.app.url}/manual`);
    assert.equal(manual.headers.get('content-type'), 'text/plain; charset=utf-8');
    assert.match(await manual.text(), /`undetermined` não é aprovação/);
    const csrf = /const CSRF="([A-Za-z0-9_-]+)"/.exec(html)?.[1];
    assert.ok(csrf);
    const denied = await fetch(`${f.app.url}/api/diagnostics`, { method:'POST', headers:{ 'content-type':'application/json', origin:f.app.url }, body:'{}' });
    assert.equal(denied.status, 403);
    const allowed = await fetch(`${f.app.url}/api/diagnostics`, { method:'POST', headers:{ 'content-type':'application/json', origin:f.app.url, 'x-covil-csrf':csrf }, body:'{}' });
    assert.deepEqual(await allowed.json(), { local:true, paidCalls:0 });
    const configured = await f.store.getSettings(); configured.vertexProject='covil-inspect'; await f.store.saveSettings(configured);
    const previousAuthorization = process.env.COVIL_HOM004_REMOTE_PROCESSING_AUTHORIZED;
    try {
      delete process.env.COVIL_HOM004_REMOTE_PROCESSING_AUTHORIZED;
      const remoteAttempt = await fetch(`${f.app.url}/api/inspections/start`, { method:'POST', headers:{ 'content-type':'application/json', origin:f.app.url, 'x-covil-csrf':csrf }, body:JSON.stringify({ sourceName:'synthetic.vlg', remoteProcessingAuthorized:true }) });
      assert.equal(remoteAttempt.status,403); assert.equal((await remoteAttempt.json() as {error:string}).error,'remote_processing_environment_authorization_required');
    } finally {
      if (previousAuthorization === undefined) delete process.env.COVIL_HOM004_REMOTE_PROCESSING_AUTHORIZED;
      else process.env.COVIL_HOM004_REMOTE_PROCESSING_AUTHORIZED=previousAuthorization;
    }
    const port = Number(new URL(f.app.url).port);
    const wrongHostStatus = await new Promise<number>((resolve, reject) => {
      const request = httpRequest({ hostname:'127.0.0.1', port, path:'/api/state', headers:{ host:'example.invalid', 'x-covil-csrf':csrf } }, response => {
        response.resume(); response.once('end', () => resolve(response.statusCode ?? 0));
      });
      request.once('error', reject); request.end();
    });
    assert.equal(wrongHostStatus, 421);
  } finally { await f.app.close(); await rm(f.home, { recursive:true, force:true }); }
});

test('public Ed25519 PEM settings accept conventional newlines, persist/reload, and reject private or extra cryptographic material', async () => {
  const f = await setup();
  try {
    const html = await (await fetch(f.app.url)).text(); const csrf = /const CSRF="([A-Za-z0-9_-]+)"/.exec(html)?.[1]; assert.ok(csrf);
    const keyObject = signingPublicKey.export({ type:'spki', format:'pem' }).toString();
    const encoded = keyObject.replace(/-----[^-]+-----|\s/g, '');
    const multilinePem = `-----BEGIN PUBLIC KEY-----\r\n${encoded.match(/.{1,24}/g)!.join('\r\n')}\r\n-----END PUBLIC KEY-----\r\n`;
    const settings = { ...(await f.store.getSettings()), issuerId:'subject:test-public-key', issuerPublicKeyPem:multilinePem, offlineTrustedPublicKeyPem:multilinePem };
    const save = await fetch(`${f.app.url}/api/settings`, { method:'POST', headers:{ 'content-type':'application/json', origin:f.app.url, 'x-covil-csrf':csrf }, body:JSON.stringify(settings) });
    assert.equal(save.status,200);
    assert.equal((await f.store.getSettings()).issuerPublicKeyPem,keyObject);
    const restored = new OperatorStore(f.store.paths); assert.equal((await restored.getSettings()).offlineTrustedPublicKeyPem,keyObject);
    const serialized = await readFile(f.store.paths.settings,'utf8'); assert.doesNotMatch(serialized,/PRIVATE KEY/);
    const privatePem = signingPrivateKey.export({ type:'pkcs8', format:'pem' }).toString();
    const rejectedPrivate = await fetch(`${f.app.url}/api/settings`, { method:'POST', headers:{ 'content-type':'application/json', origin:f.app.url, 'x-covil-csrf':csrf }, body:JSON.stringify({ ...settings, issuerPublicKeyPem:privatePem }) });
    assert.equal(rejectedPrivate.status,400); assert.equal((await rejectedPrivate.json() as {error:string}).error,'private_key_not_allowed');
    await assert.rejects(f.store.saveSettings({ ...settings, issuerPublicKeyPem:privatePem }), /private_key_not_allowed/);
    const rsa = generateKeyPairSync('rsa', { modulusLength:2048 }).publicKey.export({ type:'spki', format:'pem' }).toString();
    for (const invalid of [rsa, '-----BEGIN PUBLIC KEY-----\n!!\n-----END PUBLIC KEY-----\n', `${multilinePem}untrusted trailing text`]) {
      const response: Response = await fetch(`${f.app.url}/api/settings`, { method:'POST', headers:{ 'content-type':'application/json', origin:f.app.url, 'x-covil-csrf':csrf }, body:JSON.stringify({ ...settings, issuerPublicKeyPem:invalid }) });
      assert.equal(response.status,400);
    }
    assert.equal((await f.store.getSettings()).issuerPublicKeyPem,keyObject);
  } finally { await f.app.close(); await rm(f.home,{recursive:true,force:true}); }
});

test('operator history is private and interrupted runs are never recovered as completed', async () => {
  const home = await mkdtemp(join(tmpdir(), 'covil-operator-recovery-'));
  const dataRoot = join(home, 'data', 'operator'); const configRoot = join(home, 'config', 'covil-inspect');
  const paths = { home, dataRoot, configRoot, quarantine:join(dataRoot,'quarantine'), history:join(dataRoot,'history'), evidence:join(dataRoot,'evidence'), artifacts:join(dataRoot,'artifacts'), settings:join(configRoot,'settings.json') };
  try {
    const first = new OperatorStore(paths); await first.initialize();
    const run = first.newRun('../synthetic.vlg', false); run.state = 'processing'; await first.saveRun(run);
    const settings = await first.getSettings(); await first.saveSettings(settings);
    const historyMode = (await stat(join(paths.history, `${run.id}.json`))).mode & 0o777;
    const settingsMode = (await stat(paths.settings)).mode & 0o777;
    assert.equal(historyMode, 0o600); assert.equal(settingsMode, 0o600);
    const source = JSON.parse(await readFile(join(paths.history, `${run.id}.json`), 'utf8')) as { sourceName:string };
    assert.equal(source.sourceName, 'synthetic.vlg');
    const second = new OperatorStore(paths);
    await assert.rejects(second.initialize(), /operator_already_running/);
    await assert.rejects(createOperatorApplication({ store:new OperatorStore(paths) }), /operator_already_running/);
    assert.equal((await first.getRun(run.id)).state, 'processing');
    await first.close();
    const staleLock = join(paths.dataRoot, '.operator-instance-lock');
    await mkdir(staleLock, { mode:0o700 });
    await writeFile(join(staleLock, 'owner.json'), `${JSON.stringify({ schemaVersion:'covil.inspect.operator-lock/1', pid:99_999_999, hostname:hostname(), processStartToken:'stale', token:randomUUID(), createdAt:new Date(0).toISOString() })}\n`, { mode:0o600 });
    await second.initialize();
    const recovered = await second.getRun(run.id);
    assert.equal(recovered.state, 'interrupted');
    assert.equal(recovered.failureCode, 'operator_process_interrupted');
    await assert.rejects(second.getRun('../escape'), /invalid_inspection_id/);
    await second.close();
  } finally { await rm(home, { recursive:true, force:true }); }
});

test('desktop installer explicit read-only plan and the install/uninstall scripts parse without sudo', async () => {
  const home = await mkdtemp(join(tmpdir(), 'covil-install-plan-'));
  try {
    const output = execFileSync('bash', ['scripts/install-desktop.sh','--plan'], { cwd:process.cwd(), env:{ ...process.env, HOME:home }, encoding:'utf8' });
    assert.match(output, /Plano somente leitura/);
    assert.equal(await access(join(home, '.local')).then(() => true, () => false), false);
    execFileSync('bash', ['-n', 'scripts/install-desktop.sh'], { cwd:process.cwd() });
    execFileSync('bash', ['-n', 'scripts/uninstall-desktop.sh'], { cwd:process.cwd() });
  } finally { await rm(home, { recursive:true, force:true }); }
});

test('desktop install, update and uninstall preserve XDG history and settings in an isolated HOME', async () => {
  const home = await mkdtemp(join(tmpdir(), 'covil-install-lifecycle-'));
  const env = { ...process.env, HOME:home, XDG_CONFIG_HOME:join(home,'.config'), XDG_DATA_HOME:join(home,'.local','share') };
  const settings = join(env.XDG_CONFIG_HOME,'covil-inspect','settings.json');
  const history = join(env.XDG_DATA_HOME,'covil-inspect','operator','history','install-test.json');
  try {
    const checkout=join(home,'checkout');
    await mkdir(checkout);
    for(const name of ['src','test','scripts','docs','package.json','package-lock.json','tsconfig.json']) await cp(join(process.cwd(),name),join(checkout,name),{recursive:true});
    await mkdir(join(env.XDG_CONFIG_HOME,'covil-inspect'),{recursive:true});
    await mkdir(join(env.XDG_DATA_HOME,'covil-inspect','operator','history'),{recursive:true});
    await writeFile(settings,'{"preserve":"settings"}\n'); await writeFile(history,'{"preserve":"history"}\n');
    execFileSync('bash',['scripts/install-desktop.sh'],{cwd:checkout,env,stdio:'pipe'});
    assert.equal((await stat(join(home,'.local','bin','covil-inspect'))).mode & 0o111,0o111);
    assert.match(await readFile(join(home,'.local','share','applications','org.covil.inspect.desktop'),'utf8'),/Name=COVIL Inspect/);
    execFileSync('bash',['scripts/install-desktop.sh','--keep-old'],{cwd:checkout,env,stdio:'pipe'});
    assert.equal(JSON.parse(await readFile(join(home,'.local','opt','covil-inspect.old','node_modules','minimatch','package.json'),'utf8')).version,'11.0.10');
    assert.equal(await readFile(settings,'utf8'),'{"preserve":"settings"}\n');
    assert.equal(await readFile(history,'utf8'),'{"preserve":"history"}\n');
    execFileSync('bash',['scripts/uninstall-desktop.sh'],{cwd:checkout,env,input:'REMOVER\n',stdio:'pipe'});
    assert.equal(await access(join(home,'.local','opt','covil-inspect')).then(()=>true,()=>false),false);
    assert.equal(await readFile(settings,'utf8'),'{"preserve":"settings"}\n');
    assert.equal(await readFile(history,'utf8'),'{"preserve":"history"}\n');
    execFileSync('bash',['scripts/uninstall-desktop.sh','--remove-data'],{cwd:checkout,env,input:'REMOVER\nAPAGAR-DADOS\n',stdio:'pipe'});
    assert.equal(await access(join(home,'.local','share','covil-inspect')).then(()=>true,()=>false),false);
    assert.equal(await access(join(home,'.config','covil-inspect')).then(()=>true,()=>false),false);
  } finally { await rm(home,{recursive:true,force:true}); }
});

test('simulated desktop workflow ingests CTRL-009, preserves an undetermined opinion, externalizes signature, and verifies without paid services', async () => {
  const home = await mkdtemp(join(tmpdir(), 'covil-operator-flow-'));
  const dataRoot = join(home, 'data', 'operator'); const configRoot = join(home, 'config', 'covil-inspect');
  const store = new OperatorStore({ home, dataRoot, configRoot, quarantine:join(dataRoot,'quarantine'), history:join(dataRoot,'history'), evidence:join(dataRoot,'evidence'), artifacts:join(dataRoot,'artifacts'), settings:join(configRoot,'settings.json') });
  await store.initialize();
  const signer = createEd25519Signer(signingPrivateKey);
  let opinionInput: { inspectionId:string; ingestion:Awaited<ReturnType<typeof ingest>>; generatedAt:string } | undefined;
  let opinion: ReturnType<typeof consolidateOpinion> | undefined;
  const runtime = {
    async diagnose() { return { paidCalls:0 }; },
    async ingestPackage(input: { bytes:AsyncIterable<Uint8Array> }) {
      return ingest(input.bytes, store.paths.quarantine, { lookup:async () => ({ status:'found' as const, state:'active' as const, subjectId:'subject:synthetic-developer', publicKey:signingPublicKey }) });
    },
    async inspectIngested(input: { id:string; ingestion:Awaited<ReturnType<typeof ingest>>; progress:(event:OperatorProgress)=>void }) {
      if (!('receipt' in input.ingestion) || input.ingestion.status !== 'ready') throw new Error('synthetic_fixture_ingestion_not_ready');
      const sourceReceipt = input.ingestion.receipt;
      const generatedAt = '2026-12-03T12:00:00.000Z'; opinionInput = { inspectionId:input.id, ingestion:input.ingestion, generatedAt };
      opinion = consolidateOpinion(opinionInput);
      const inspectorIds = ['clamav','yara','osv-scanner','gitleaks','retirejs','semgrep','covil-ast','text'] as const;
      const inspectorSummaries:InspectorResult[] = inspectorIds.map(inspector => {
        input.progress({ stage:'hom003', state:'completed', inspector, version:'simulated', durationMs:1, findings:0 });
        return { inspector, version:'simulated', status:'partial', inputSha256:sourceReceipt.sha256, configurationSha256:'0'.repeat(64), rulesSha256:'0'.repeat(64),
          observedAt:generatedAt, durationMs:1, findings:[], coverage:{ examined:0, skipped:0, basis:'unknown' }, limitations:['simulated_fixture_only'], evidence:[] };
      });
      input.progress({ stage:'hom004', state:'skipped', code:'remote_processing_not_authorized' });
      return { state:'partial' as const, opinion, inspectorSummaries, privateSource:{ ingestion:input.ingestion, deterministicRound:null, generatedAt } };
    },
    async resolveOpinion() { if (!opinion || !opinionInput) throw new Error('test_provenance_unavailable'); return { opinion, input:opinionInput }; },
    async verifyPackage(bytes:Buffer, originalObject?:Uint8Array) {
      return verifyOpinionPackage(bytes, { resolveKey:async keyId => keyId === signer.keyId ? { status:'found' as const, publicKey:signingPublicKey, subjectId:'subject:inspect-test', keyState:'active' as const, source:'offline_trust_store' as const } : { status:'unknown' as const }, ...(originalObject ? { originalObject } : {}) });
    },
  } as unknown as OperatorRuntime;
  const app = await createOperatorApplication({ store, runtime });
  try {
    const fixture = await readFile('test/controls/vlgs/CTRL-009.vlg');
    const page = await (await fetch(app.url)).text(); const csrf = /const CSRF="([A-Za-z0-9_-]+)"/.exec(page)?.[1]; assert.ok(csrf);
    const api = async (path:string, method='GET', body?:BodyInit, contentType='application/json') => fetch(`${app.url}${path}`, { method, headers:{ origin:app.url, 'x-covil-csrf':csrf, ...(method==='GET'?{}:{'content-type':contentType}) }, ...(body===undefined?{}:{body}) });
    const startedResponse = await api('/api/inspections/start','POST',JSON.stringify({ sourceName:'CTRL-009.vlg', remoteProcessingAuthorized:false }));
    assert.equal(startedResponse.status,201); const started = await startedResponse.json() as {id:string};
    const upload = await api(`/api/inspections/${started.id}/package`,'PUT',fixture,'application/octet-stream'); assert.equal(upload.status,202);
    let run: { state:string; opinion?: { verdict:string }; privateSource?:unknown; inspectorSummaries:unknown[] } | undefined;
    for (let attempt=0; attempt<30; attempt++) {
      run = await (await api(`/api/history/${started.id}`)).json() as typeof run;
      if (run?.state !== 'processing') break;
      await new Promise(resolve => setTimeout(resolve,50));
    }
    assert.equal(run?.state,'partial'); assert.equal(run?.opinion?.verdict,'undetermined'); assert.equal('privateSource' in (run ?? {}),false);
    assert.equal(run?.inspectorSummaries.length,8);
    const settings = await store.getSettings(); settings.issuerId='subject:inspect-test'; settings.issuerPublicKeyPem=signingPublicKey.export({ type:'spki', format:'pem' }).toString(); await store.saveSettings(settings);
    const draftResponse = await api(`/api/inspections/${started.id}/signing-draft`,'POST','{}'); assert.equal(draftResponse.status,201);
    const draft = await draftResponse.json() as { id:string };
    const unsignedResponse = await api(`/api/drafts/${draft.id}/unsigned`); assert.equal(unsignedResponse.status,200); const unsignedBytes=Buffer.from(await unsignedResponse.arrayBuffer());
    const manifest = JSON.parse((await readZip(unsignedBytes)).get('sdp.json')!.toString('utf8')) as { creator:{id:string;name:string}; metadata:{emittedAt:string} };
    const signed = await emitOpinionPackage(opinion!, signer, { issuerId:manifest.creator.id, issuerName:manifest.creator.name, emittedAt:manifest.metadata.emittedAt, provenanceInput:opinionInput! });
    const finalizedResponse = await api(`/api/drafts/${draft.id}/signed`,'POST',new Uint8Array(signed.bytes),'application/octet-stream'); assert.equal(finalizedResponse.status,200);
    const finalized = await finalizedResponse.json() as { state:string; verification:{ packageIntegrity:string; signature:string; identity:string } };
    assert.equal(finalized.state,'emitted'); assert.equal(finalized.verification.packageIntegrity,'valid'); assert.equal(finalized.verification.signature,'valid'); assert.equal(finalized.verification.identity,'not_checked');
    const exported = await api(`/api/inspections/${started.id}/signed-opinion`); assert.equal(exported.status,200);
    const checkedResponse = await api('/api/verify','POST',Buffer.from(await exported.arrayBuffer()),'application/octet-stream'); assert.equal(checkedResponse.status,200);
    const checked = await checkedResponse.json() as { id:string; result:{ verdict:string; originalObjectBinding:string } };
    assert.equal(checked.result.verdict,'undetermined'); assert.equal(checked.result.originalObjectBinding,'not_checked');
    const linked = await api(`/api/verify/${checked.id}/original`,'POST',fixture,'application/octet-stream'); assert.equal(linked.status,200);
    const linkedResult = await linked.json() as { result:{ originalObjectBinding:string } }; assert.equal(linkedResult.result.originalObjectBinding,'matched');
    const exportedReport = await api(`/api/history/${started.id}/report`); assert.equal(exportedReport.status,200);
    assert.equal(JSON.parse(await exportedReport.text()).verdict,'undetermined');
  } finally { await app.close(); await rm(home,{recursive:true,force:true}); }
});

 test('scanner environment overrides saved values and works without a saved file', async () => {
  const home = await mkdtemp(join(tmpdir(), 'covil-scanner-env-'));
  const previous = process.env.COVIL_YARA_RULES;
  try {
    process.env.COVIL_YARA_RULES = '/test/environment.yar';
    assert.equal((await readScannerEnvironment(home)).COVIL_YARA_RULES, '/test/environment.yar');
    const directory = join(home, '.local', 'share', 'covil-inspect');
    await mkdir(directory, { recursive: true });
    await writeFile(join(directory, 'scanner-data.env'), 'COVIL_YARA_RULES=/test/saved.yar\n', { mode: 0o600 });
    assert.equal((await readScannerEnvironment(home)).COVIL_YARA_RULES, '/test/environment.yar');
    delete process.env.COVIL_YARA_RULES;
    assert.equal((await readScannerEnvironment(home)).COVIL_YARA_RULES, '/test/saved.yar');
  } finally {
    if (previous === undefined) delete process.env.COVIL_YARA_RULES;
    else process.env.COVIL_YARA_RULES = previous;
    await rm(home, { recursive: true, force: true });
  }
});

 test('installed diagnostic recognizes actual scanner labels and provenance', () => {
  const output = [
    'Retire.js: instalado no lockfile e executável (6.1.2); operacional: não testado',
    'Retire.js: base local configurada e legível',
    'retirejs: proveniência e tamanhos conferem; hashes completos serão conferidos antes da rodada operacional',
    'Semgrep: instalado e executável (1.187.0); operacional: não testado',
    'Semgrep CE: versão compatível com o adaptador',
    'Semgrep: arquivo local de regras legível',
    'semgrep: proveniência e tamanhos conferem',
    'OSV-Scanner: instalado e executável (osv-scanner version: 2.7.1); operacional: não testado',
    'OSV-Scanner: diretório de base configurado e legível',
    'osv-scanner: proveniência e tamanhos conferem',
  ].join('\n');
  for (const [id, version] of [['retirejs','6.1.2'],['semgrep','1.187.0'],['osv-scanner','osv-scanner version: 2.7.1']] as const) {
    const result = inspectorDiagnostic(output, id);
    assert.equal(result.availability, 'available');
    assert.equal(result.version, version);
    assert.equal(result.configuration, 'provenance_verified');
    assert.equal(result.operational, 'not_tested_by_diagnosis');
  }
});

 test('remote processing policy defaults to deny and explicit environment denial prevails', async () => {
  const { remoteProcessingAllowed, DEFAULT_OPERATOR_SETTINGS } = await import('../src/operator/store.js');
  const enabled = { ...DEFAULT_OPERATOR_SETTINGS, remoteProcessingEnabled: true };
  assert.equal(remoteProcessingAllowed(DEFAULT_OPERATOR_SETTINGS, ''), false);
  assert.equal(remoteProcessingAllowed(enabled, '0'), false);
  assert.equal(remoteProcessingAllowed(enabled, 'invalid'), false);
  assert.equal(remoteProcessingAllowed(DEFAULT_OPERATOR_SETTINGS, '1'), true);
  const previous = process.env.COVIL_HOM004_REMOTE_PROCESSING_AUTHORIZED;
  try {
    delete process.env.COVIL_HOM004_REMOTE_PROCESSING_AUTHORIZED;
    assert.equal(remoteProcessingAllowed(DEFAULT_OPERATOR_SETTINGS), false);
    assert.equal(remoteProcessingAllowed(enabled), true);
  } finally {
    if (previous === undefined) delete process.env.COVIL_HOM004_REMOTE_PROCESSING_AUTHORIZED;
    else process.env.COVIL_HOM004_REMOTE_PROCESSING_AUTHORIZED = previous;
  }
});
