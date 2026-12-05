import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { readZip } from '../src/zip.js';
import { CoverageMatrix, coverageInventory, type MatrixInvocation } from '../src/deterministic/coverage-matrix.js';
import { CoverageFragmentStore } from '../src/deterministic/coverage-fragments.js';
import { EvidenceStore } from '../src/deterministic/evidence-store.js';
import { deriveCoverageSummary } from '../src/deterministic/coverage-contract.js';
import type { ActivityRecord } from '../src/deterministic/activity.js';
import type { InspectorResult } from '../src/deterministic/contracts.js';

const hash=(bytes:Buffer)=>createHash('sha256').update(bytes).digest('hex');
const time='2026-12-04T00:00:00.000Z';
async function fixture(){
  const bytes=await readFile('test/fixtures/game-spec-signed.vlg');
  const files=await readZip(bytes),objectSha256=hash(bytes),inventorySha256=hash(files.get('integrity.json')!);
  const store=new EvidenceStore(),matrix=new CoverageMatrix('inspection',objectSha256,inventorySha256,files,store);
  const invocation=(id:string,kind:'initial'|'complementary'='initial',scope=[...files.keys()]):MatrixInvocation=>{
    const activityEvidence=store.put(Buffer.from(JSON.stringify({schemaVersion:'covil.activity/0.1',inspectionId:'inspection',objectSha256,roundId:id,invocationId:id,inspectorId:'clamav',operations:[]})),'application/json');
    const result:InspectorResult={inspector:'clamav',version:'1.5.4',status:'partial',inputSha256:objectSha256,configurationSha256:'a'.repeat(64),rulesSha256:'b'.repeat(64),observedAt:time,durationMs:0,findings:[],coverage:{examined:0,skipped:0,basis:'unknown'},limitations:[],evidence:[activityEvidence]};
    return {roundId:id,kind,invocationId:id,startedAt:time,endedAt:time,scope,result,operations:[],activityEvidence};
  };
  return {files,inventorySha256,store,matrix,invocation};
}
test('inspection inventory includes both control files and rejects changed payload',async()=>{
  const f=await fixture(),inventory=coverageInventory(f.files,f.inventorySha256);
  assert.equal(inventory.size,f.files.size);
  for(const [path,bytes] of f.files)assert.equal(inventory.get(path),hash(bytes));
  const changed=new Map(f.files);changed.set('sdp.json',Buffer.from('{}'));
  assert.throws(()=>coverageInventory(changed,f.inventorySha256));
  assert.throws(()=>coverageInventory(f.files,'0'.repeat(64)));
});
test('matrix preserves unknowns, consolidates repeated scope and round trips fragments',async()=>{
  const f=await fixture(),initial=f.matrix.append(f.invocation('initial'));
  assert.equal(initial.units.length,f.files.size);
  const second=f.matrix.append(f.invocation('second','complementary',['integrity.json']));
  assert.equal(second.units.length,initial.units.length);
  assert.equal(second.observations.length,initial.observations.length+1);
  const summary=deriveCoverageSummary(second);
  assert.equal(summary.activity.rounds,2);
  assert.equal(summary.completeness,'partial');
  assert.equal((summary.coverageByUnitKind.file as {examined:unknown}).examined,null);
  assert.ok(second.observations.every(o=>o.outcome==='undetermined'));
  const fragments=new CoverageFragmentStore(f.store);
  assert.deepEqual(fragments.read(fragments.publish(second)),second);
});
test('matrix rejects repeated invocation, foreign scope and mismatched evidence',async()=>{
  const f=await fixture(),first=f.invocation('initial');
  f.matrix.append(first);
  assert.throws(()=>f.matrix.append(first));
  assert.throws(()=>f.matrix.append(f.invocation('foreign','complementary',['foreign.js'])));
  const other=f.invocation('other','complementary',['signature.json']);
  assert.throws(()=>f.matrix.append({...other,activityEvidence:first.activityEvidence}));
  assert.equal(f.matrix.snapshot()[0]?.rounds.length,1);
});

async function nativeFixture(){
  const f=await fixture();
  const native=(id:string,inspector:InspectorResult['inspector'],stdout:Buffer,scope:string[],confirmed=true,kind:'initial'|'complementary'='initial'):MatrixInvocation=>{
    const base=f.invocation(id,kind,scope);
    const operations:ActivityRecord[]=[{operationId:id+'-scan',inspectorId:inspector,kind:'native_scan',requestedAt:time,launcherStartedAt:time,nativeExecution:confirmed?'confirmed':'unknown',startedAt:confirmed?time:null,endedAt:time,state:confirmed?'completed':'failed',exitCode:confirmed?0:2,reason:confirmed?null:'scanner_failed'}];
    const activityEvidence=f.store.put(Buffer.from(JSON.stringify({schemaVersion:'covil.activity/0.1',inspectionId:'inspection',objectSha256:base.result.inputSha256,roundId:id,invocationId:id,inspectorId:inspector,operations})),'application/json');
    return {...base,operations,activityEvidence,result:{...base.result,inspector,status:confirmed?'partial':'failed',exitCode:confirmed?0:2,evidence:[f.store.put(stdout,inspector==='clamav'||inspector==='yara'?'text/plain':'application/json'),activityEvidence]}};
  };
  return {...f,native};
}
test('confirmed ClamAV output counts only reported files as submitted, not verified or passed',async()=>{
  const f=await nativeFixture(),scope=['integrity.json','signature.json'];
  const ledger=f.matrix.append(f.native('clam','clamav',Buffer.from('/input/integrity.json: OK\n'),scope));
  const summary=deriveCoverageSummary(ledger);
  const counts=summary.coverageByUnitKind.file as {eligible:number;submittedKnown:number;examined:unknown;examinedKnown:number};
  assert.equal(counts.eligible,f.files.size);
  assert.equal(counts.submittedKnown,1);
  assert.equal(counts.examined,null);
  assert.equal(counts.examinedKnown,0);
  assert.ok(ledger.observations.every(o=>o.outcome==='undetermined'));
  assert.equal(ledger.observations.filter(o=>o.submitted==='yes').length,1);
});
test('Semgrep distinguishes explicit exclusion and failed execution from confirmed submission',async()=>{
  const f=await nativeFixture(),scope=['integrity.json','signature.json'];
  const stdout=Buffer.from(JSON.stringify({results:[],paths:{scanned:['integrity.json'],skipped:[{path:'signature.json'}]},errors:[]}));
  const ledger=f.matrix.append(f.native('sem','semgrep',stdout,scope));
  assert.equal(ledger.observations[0]?.submitted,'yes');
  assert.equal(ledger.observations[0]?.examination,'unknown');
  assert.equal(ledger.observations[1]?.examination,'not_examined');
  const again=f.matrix.append(f.native('sem-failed','semgrep',stdout,scope,false,'complementary'));
  assert.ok(again.observations.filter(o=>o.invocationId==='sem-failed').every(o=>o.submitted==='unknown'&&o.examination==='unknown'));
  assert.deepEqual(again.observations.slice(0,2),ledger.observations);
});
test('OSV prior dependency identity does not count as a new submission when absent in complementary output',async()=>{
  const f=await nativeFixture(),scope=['integrity.json'];
  const stdout=Buffer.from(JSON.stringify({results:[{source:{path:'integrity.json'},packages:[{package:{name:'fixture',version:'1.0.0',ecosystem:'npm'},vulnerabilities:[]}]}]}));
  const ledger=f.matrix.append(f.native('osv','osv-scanner',stdout,scope));
  const unit=ledger.units.find(u=>u.kind==='dependency');
  assert.ok(unit);
  assert.equal(ledger.observations.find(o=>o.unitId===unit.unitId)?.submitted,'yes');
  const again=f.matrix.append(f.native('osv-repeat','osv-scanner',Buffer.from('{"results":[]}'),scope,true,'complementary'));
  assert.equal(again.units.filter(u=>u.kind==='dependency').length,1);
  assert.equal(again.observations.find(o=>o.unitId===unit.unitId&&o.invocationId==='osv-repeat')?.submitted,'unknown');
  assert.equal(again.observations.find(o=>o.unitId===unit.unitId&&o.invocationId==='osv-repeat')?.outcome,'undetermined');
});
