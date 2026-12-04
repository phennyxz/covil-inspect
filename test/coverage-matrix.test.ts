import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { readZip } from '../src/zip.js';
import { CoverageMatrix, coverageInventory, type MatrixInvocation } from '../src/deterministic/coverage-matrix.js';
import { CoverageFragmentStore } from '../src/deterministic/coverage-fragments.js';
import { EvidenceStore } from '../src/deterministic/evidence-store.js';
import { deriveCoverageSummary } from '../src/deterministic/coverage-contract.js';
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
