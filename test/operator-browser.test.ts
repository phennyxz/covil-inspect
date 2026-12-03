import { strict as assert } from 'node:assert';
import { createHash, createPrivateKey, createPublicKey } from 'node:crypto';
import { access, mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { spawn, type ChildProcess } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { createOperatorApplication } from '../src/operator/http.js';
import { OperatorStore } from '../src/operator/store.js';
import { ingest } from '../src/ingest.js';
import { consolidateOpinion } from '../src/hom005.js';
import { createEd25519Signer, emitOpinionPackage, verifyOpinionPackage } from '../src/hom006.js';
import type { InspectorResult } from '../src/deterministic/contracts.js';
import type { OperatorProgress, OperatorRuntime } from '../src/operator/runtime.js';
import { readZip } from '../src/zip.js';

const chromePath = process.env.COVIL_CHROME_PATH || '/opt/google/chrome/chrome';
const chromeAvailable = process.env.COVIL_TEST_BROWSER === '1' && await access(chromePath).then(() => true, () => false);
const keySeed = Buffer.from('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60','hex');
const privateKey = createPrivateKey({ key:Buffer.concat([Buffer.from('302e020100300506032b657004220420','hex'),keySeed]), format:'der', type:'pkcs8' });
const publicKey = createPublicKey(privateKey);

interface CdpConnection {
  call<T=unknown>(method:string, params?:Record<string,unknown>):Promise<T>;
  onEvent(listener:(method:string, params:Record<string,unknown>)=>void):void;
  close():void;
}
interface CdpTarget { type:string; webSocketDebuggerUrl:string }
interface CdpEvaluation { exceptionDetails?:unknown; result?:{value?:unknown} }

async function connectCdp(url:string):Promise<CdpConnection> {
  const socket = new WebSocket(url); await new Promise<void>((resolve,reject)=>{ socket.addEventListener('open',()=>resolve(),{once:true}); socket.addEventListener('error',()=>reject(new Error('chrome_cdp_connect_failed')),{once:true}); });
  let nextId=0; const pending=new Map<number,{resolve:(value:unknown)=>void;reject:(error:Error)=>void}>(); const listeners:Array<(method:string,params:Record<string,unknown>)=>void>=[];
  socket.addEventListener('message',event=>{ const message=JSON.parse(String(event.data)) as {id?:number;result?:unknown;error?:{message?:string};method?:string;params?:Record<string,unknown>};
    if(message.id!==undefined){const item=pending.get(message.id);if(!item)return;pending.delete(message.id);if(message.error)item.reject(new Error(message.error.message||'chrome_cdp_command_failed'));else item.resolve(message.result);}
    else if(message.method)for(const listener of listeners)listener(message.method,message.params??{});
  });
  return { call<T=unknown>(method:string,params:Record<string,unknown>={}){const id=++nextId;return new Promise<T>((resolve,reject)=>{pending.set(id,{resolve:value=>resolve(value as T),reject});socket.send(JSON.stringify({id,method,params}));});}, onEvent(listener:(method:string,params:Record<string,unknown>)=>void){listeners.push(listener);}, close(){socket.close();} };
}

test('Chromium executes the CTRL-009 operator flow, signing, downloads, evidence and verification under CSP', { skip:!chromeAvailable, timeout:180_000 }, async t => {
  const home=await mkdtemp(join(tmpdir(),'covil-browser-flow-')); const chromeProfile=join(home,'chrome'); const downloads=join(home,'downloads'); await mkdir(downloads);
  const dataRoot=join(home,'data','operator'), configRoot=join(home,'config','covil-inspect');
  const store=new OperatorStore({home,dataRoot,configRoot,quarantine:join(dataRoot,'quarantine'),history:join(dataRoot,'history'),evidence:join(dataRoot,'evidence'),artifacts:join(dataRoot,'artifacts'),settings:join(configRoot,'settings.json')});
  await store.initialize(); const signer=createEd25519Signer(privateKey); let revoked=false;
  const settings=await store.getSettings();settings.issuerId='subject:inspect-test';settings.issuerName='Synthetic Inspect';settings.issuerPublicKeyPem=publicKey.export({type:'spki',format:'pem'}).toString();await store.saveSettings(settings);
  const opinionInputs=new Map<string,{input:{inspectionId:string;ingestion:Awaited<ReturnType<typeof ingest>>;generatedAt:string};opinion:ReturnType<typeof consolidateOpinion>}>();
  const evidenceBytes=Buffer.from('synthetic private evidence for browser workflow');
  const runtime={
    async diagnose(){return {paidCalls:0};},
    async ingestPackage(input:{bytes:AsyncIterable<Uint8Array>}){return ingest(input.bytes,store.paths.quarantine,{lookup:async()=>({status:'found' as const,state:revoked?'revoked' as const:'active' as const,subjectId:'subject:synthetic-developer',publicKey})});},
    async inspectIngested(input:{id:string;ingestion:Awaited<ReturnType<typeof ingest>>;progress:(event:OperatorProgress)=>void}){
      const generatedAt='2026-12-03T12:00:00.000Z'; const opinionInput={inspectionId:input.id,ingestion:input.ingestion,generatedAt}; const opinion=consolidateOpinion(opinionInput); opinionInputs.set(input.id,{input:opinionInput,opinion});
      const rows:InspectorResult[]=[];
      if(input.ingestion.status==='ready'){
        const ids=['clamav','yara','osv-scanner','gitleaks','retirejs','semgrep','covil-ast','text'] as const;
        for(const inspector of ids){input.progress({stage:'hom003',state:'completed',inspector,version:'synthetic',durationMs:1,findings:0});
          const evidence=inspector==='text'?[{sha256:createHash('sha256').update(evidenceBytes).digest('hex'),bytes:evidenceBytes.length,mediaType:'text/plain',private:true as const}]:[];
          if(evidence.length)await store.saveEvidence(input.id,evidence[0]!,evidenceBytes);
          rows.push({inspector,version:'synthetic',status:'partial',inputSha256:input.ingestion.receipt.sha256,configurationSha256:'0'.repeat(64),rulesSha256:'0'.repeat(64),observedAt:generatedAt,durationMs:1,findings:[],coverage:{examined:1,skipped:0,basis:'tool-reported'},limitations:['browser_simulation'],evidence});
        }
      }
      input.progress({stage:'hom004',state:'skipped',code:'remote_processing_not_authorized'});
      return {state:'partial' as const,opinion,inspectorSummaries:rows,privateSource:{ingestion:input.ingestion,deterministicRound:null,generatedAt}};
    },
    async resolveOpinion(record:{id:string}){const value=opinionInputs.get(record.id);if(!value)throw new Error('test_provenance_unavailable');return value;},
    async verifyPackage(bytes:Buffer,originalObject?:Uint8Array){return verifyOpinionPackage(bytes,{resolveKey:async keyId=>keyId===signer.keyId?{status:'found' as const,publicKey,subjectId:'subject:inspect-test',keyState:'active' as const,source:'offline_trust_store' as const}:{status:'unknown' as const},...(originalObject?{originalObject}:{})});},
  } as unknown as OperatorRuntime;
  const app=await createOperatorApplication({store,runtime}); let chrome:ChildProcess|undefined; let cdp:CdpConnection|undefined;
  const browserErrors:string[]=[];
  try {
    const env={...process.env,HOME:home}; chrome=spawn(chromePath,['--headless=new','--no-sandbox','--disable-dev-shm-usage','--disable-gpu','--no-first-run','--no-default-browser-check',`--user-data-dir=${chromeProfile}`,'--remote-debugging-port=0',`--app=${app.url}`],{stdio:['ignore','ignore','pipe'],env});
    let stderr=''; chrome.stderr?.on('data',chunk=>{stderr+=String(chunk).slice(-2000);});
    const portFile=join(chromeProfile,'DevToolsActivePort'); let port='';
    for(let i=0;i<100;i++){if(chrome.exitCode!==null)throw new Error(`chrome_exited:${chrome.exitCode}:${stderr.slice(-500)}`);try{port=(await readFile(portFile,'utf8')).split('\n')[0]||'';if(port)break;}catch{} await new Promise(resolve=>setTimeout(resolve,100));}
    assert.ok(port,'Chrome remote debugging endpoint did not start');
    let targets:CdpTarget[]=[];for(let i=0;i<50;i++){try{targets=await (await fetch(`http://127.0.0.1:${port}/json/list`)).json() as CdpTarget[];if(targets.some(x=>x.type==='page'))break;}catch{}await new Promise(resolve=>setTimeout(resolve,100));}
    const target=targets.find(x=>x.type==='page');assert.ok(target?.webSocketDebuggerUrl,'Chromium page target unavailable');cdp=await connectCdp(target.webSocketDebuggerUrl);
    cdp.onEvent((method,params)=>{const entry=params.entry as {text?:unknown}|undefined;const text=String(entry?.text??'');if(method==='Runtime.exceptionThrown')browserErrors.push('javascript_exception');if(method==='Log.entryAdded'&&/content security policy|refused to execute|violat/i.test(text))browserErrors.push(text.slice(0,300));});
    await cdp.call('Runtime.enable');await cdp.call('Page.enable');await cdp.call('Log.enable');await cdp.call('DOM.enable');await cdp.call('Page.setDownloadBehavior',{behavior:'allow',downloadPath:downloads});
    await cdp.call('Page.navigate',{url:app.url});
    const evaluate=async(expression:string)=>{const response=await cdp!.call<CdpEvaluation>('Runtime.evaluate',{expression,awaitPromise:true,returnByValue:true});if(response.exceptionDetails)throw new Error('browser_evaluation_failed');return response.result?.value;};
    const click=async(selector:string)=>{const exists=await evaluate(`(()=>{const e=document.querySelector(${JSON.stringify(selector)});if(!e)return false;e.click();return true})()`);assert.equal(exists,true,`missing UI control ${selector}`);};
    const setFile=async(selector:string,path:string)=>{const bytes=(await readFile(path)).toString('base64');const expression=`(()=>{const input=document.querySelector(${JSON.stringify(selector)});if(!input)return false;const raw=atob(${JSON.stringify(bytes)});const data=new Uint8Array(raw.length);for(let i=0;i<raw.length;i++)data[i]=raw.charCodeAt(i);const transfer=new DataTransfer();transfer.items.add(new File([data],${JSON.stringify(path.split('/').at(-1))},{type:'application/octet-stream'}));input.files=transfer.files;input.dispatchEvent(new Event('change',{bubbles:true}));return true})()`;assert.equal(await evaluate(expression),true,`missing file input ${selector}`);};
    const waitFor=async(expression:string)=>{for(let i=0;i<200;i++){if(await evaluate(expression))return;await new Promise(resolve=>setTimeout(resolve,100));}assert.fail(`browser condition timed out: ${expression}`);};
    await waitFor(`document.readyState === 'complete' && document.querySelector('#vlg') !== null`);
    const waitDownload=async(before:Set<string>)=>{for(let i=0;i<100;i++){const names=await readdir(downloads);const result=names.find(name=>!before.has(name)&&!name.endsWith('.crdownload'));if(result)return join(downloads,result);await new Promise(resolve=>setTimeout(resolve,100));}assert.fail('browser download timed out');};
    const fixturePath=join(process.cwd(),'test/controls/vlgs/CTRL-009.vlg');
    await setFile('#vlg',fixturePath);assert.equal(await evaluate(`document.querySelector('#preflight').textContent.includes('CTRL-009.vlg')`),true);
    await click('#startInspection');await waitFor(`document.querySelector('#runProgress').textContent.includes('undetermined')`);
    await click('button[data-view="history"]');await waitFor(`document.querySelector('#historyTable button[data-open-run]') !== null`);
    assert.equal(await evaluate(`document.querySelector('#historyTable').innerHTML.includes('onclick')`),false);
    await click('#historyTable button[data-open-run]');await waitFor(`document.querySelector('#historyDetail').textContent.includes('CTRL-009.vlg')`);
    assert.equal(await evaluate(`document.querySelector('#historyDetail').textContent.includes('Evidências privadas') || document.querySelector('#historyDetail').textContent.includes('Evidência privada')`),true);
    const reportLink=await evaluate(`document.querySelector('#historyDetail a[href$="/report"]')?.getAttribute('href')`);assert.ok(reportLink);
    const evidenceLink=await evaluate(`document.querySelector('#historyDetail a[href^="/api/evidence/"]')?.getAttribute('href')`);assert.ok(evidenceLink);
    const beforeEvidence=new Set(await readdir(downloads));await click('#historyDetail a[href^="/api/evidence/"]');const evidenceDownload=await waitDownload(beforeEvidence);assert.deepEqual(await readFile(evidenceDownload),evidenceBytes);
    await click('#prepareSigning');await waitFor(`document.querySelector('#signedPackage') !== null || document.querySelector('#signingResult').textContent.length > 0`);
    assert.ok(await evaluate(`document.querySelector('#signedPackage') !== null`),`external signing draft failed: ${String(await evaluate(`document.querySelector('#signingResult').textContent`))}`);
    const unsignedLink=await evaluate(`document.querySelector('#signingResult a[href$="/unsigned"]')?.getAttribute('href')`) as string|undefined;assert.ok(unsignedLink);
    const beforeUnsigned=new Set(await readdir(downloads));await click('#signingResult a[href$="/unsigned"]');const unsignedDownload=await waitDownload(beforeUnsigned);const unsigned=await readFile(unsignedDownload);assert.ok(unsigned.length>0);
    const draftId=/\/api\/drafts\/([0-9a-f-]{36})\/unsigned/.exec(unsignedLink)?.[1];assert.ok(draftId);const manifest=JSON.parse((await readZip(unsigned)).get('sdp.json')!.toString('utf8')) as {creator:{id:string;name:string};metadata:{emittedAt:string}};
    const value=opinionInputs.values().next().value as {input:{inspectionId:string;ingestion:Awaited<ReturnType<typeof ingest>>;generatedAt:string};opinion:ReturnType<typeof consolidateOpinion>};
    const signed=await emitOpinionPackage(value.opinion,signer,{issuerId:manifest.creator.id,issuerName:manifest.creator.name,emittedAt:manifest.metadata.emittedAt,provenanceInput:value.input});
    const signedPath=join(home,'wallet-signed.sdp');await writeFile(signedPath,signed.bytes);
    await setFile('#signedPackage',signedPath);await click('#finalizeSigning');await waitFor(`document.querySelector('#historyDetail a[href$="/signed-opinion"]') !== null`);
    const beforeFinal=new Set(await readdir(downloads));await click('#historyDetail a[href$="/signed-opinion"]');const finalDownload=await waitDownload(beforeFinal);assert.deepEqual(await readFile(finalDownload),signed.bytes);
    const beforeReport=new Set(await readdir(downloads));await click('#historyDetail a[href$="/report"]');const reportDownload=await waitDownload(beforeReport);assert.equal(JSON.parse(await readFile(reportDownload,'utf8')).verdict,'undetermined');
    await click('button[data-view="verify"]');await setFile('#opinionFile',finalDownload);await setFile('#originalFile',fixturePath);await click('#verifyButton');await waitFor(`document.querySelector('#verificationResult').textContent.includes('matched')`);
    assert.equal(await evaluate(`document.querySelector('#verificationResult').textContent.includes('valid')`),true);
    assert.deepEqual(browserErrors,[]);

    // The real deterministic HOM-002/HOM-005 path presents a revoked-key case as a rejection.
    revoked=true;const revokedPath=join(process.cwd(),'test/controls/vlgs/CTRL-004.vlg');await click('button[data-view="new"]');await setFile('#vlg',revokedPath);await click('#startInspection');await waitFor(`document.querySelector('#runProgress').textContent.includes('rejected')`);
    assert.deepEqual(browserErrors,[]);
    t.diagnostic('Chromium headless completed CTRL-009 signing/download/evidence/verification and CTRL-004 rejection with no captured JavaScript or CSP violations.');
  } finally {
    cdp?.close();
    if(chrome&&chrome.exitCode===null){chrome.kill('SIGTERM');await new Promise<void>(resolve=>chrome!.once('exit',()=>resolve()));}
    await app.close();
    for(let attempt=0;attempt<5;attempt++){try{await rm(home,{recursive:true,force:true});break;}catch(error){if(attempt===4)throw error;await new Promise(resolve=>setTimeout(resolve,100));}}
  }
});
