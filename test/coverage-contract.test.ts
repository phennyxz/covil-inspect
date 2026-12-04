import { test } from 'node:test';
import assert from 'node:assert/strict';
import { acceptCoverageLedger, deriveCoverageSummary, validateCoverageLedger, type CoverageAcceptanceContext } from '../src/deterministic/coverage-contract.js';

import { EvidenceStore } from '../src/deterministic/evidence-store.js';
import { CoverageFragmentStore } from '../src/deterministic/coverage-fragments.js';

const hash='a'.repeat(64), time='2026-12-04T00:00:00.000Z';
const evidence={sha256:hash,bytes:1,mediaType:'text/plain',private:true as const};
function fixture() {
  const l={schemaVersion:'covil.coverage-ledger/0.1',inspectionId:'inspection',objectSha256:hash,inventorySha256:hash,inspectorId:'clamav',inspectorVersion:'1.5.4',configurationSha256:hash,rulesSha256:hash,
    rounds:[{roundId:'initial',kind:'initial',requestedAt:time,state:'completed' as const,invocations:[{invocationId:'scan',startedAt:time,endedAt:time,state:'completed' as const,scopeUnitIds:['file'],operations:[{operationId:'native',kind:'native_scan' as const,state:'completed',startedAt:time as string|null,endedAt:time,exitCode:0 as number|null,evidenceRefs:[evidence]}],evidenceRefs:[evidence],limitations:[]}]}],
    units:[{unitId:'file',kind:'file' as const,inventoryRefs:[{path:'game.js',sha256:hash}],applicability:'eligible' as 'eligible'|'unknown'|'not_applicable',reason:''}],
    observations:[{invocationId:'scan',unitId:'file',submitted:'yes' as 'yes'|'no'|'unknown',examination:'verified' as 'verified'|'unknown'|'not_examined',outcome:'pass' as 'pass'|'deny'|'warning'|'undetermined'|'not_applicable',findingRefs:[] as string[],evidenceRefs:[evidence],limitations:[]}],
    summary:{} as unknown,limitations:[]};
  l.summary=deriveCoverageSummary(l);return l;
}
const verify=()=>true;
test('valid ledger and derived summary',()=>{assert.equal(validateCoverageLedger(fixture(),verify),true);});
test('unknown examination is not zero',()=>{const l=fixture();l.observations[0]!.examination='unknown';l.observations[0]!.outcome='undetermined';l.summary=deriveCoverageSummary(l);assert.equal(validateCoverageLedger(l,verify),true);assert.equal((l.summary as {coverageByUnitKind:{file:{examined:unknown}}}).coverageByUnitKind.file.examined,null);});
test('reject forged summary and unknown fields',()=>{const l=fixture();l.summary={};assert.equal(validateCoverageLedger(l,verify),false);assert.equal(validateCoverageLedger({...fixture(),extra:true},verify),false);});
test('reject duplicate observations and foreign unit',()=>{const l=fixture();l.observations.push({...l.observations[0]!});l.summary=deriveCoverageSummary(l);assert.equal(validateCoverageLedger(l,verify),false);const other=fixture();other.observations[0]!.unitId='foreign';other.summary=deriveCoverageSummary(other);assert.equal(validateCoverageLedger(other,verify),false);});
test('reject missing evidence and unverified pass',()=>{assert.equal(validateCoverageLedger(fixture(),()=>false),false);const l=fixture();l.observations[0]!.examination='unknown';l.summary=deriveCoverageSummary(l);assert.equal(validateCoverageLedger(l,verify),false);});
test('refused operation is not native execution',()=>{const l=fixture();const op=l.rounds[0]!.invocations[0]!.operations[0]!;op.state='refused';op.startedAt=null;op.exitCode=null;l.observations[0]!.examination='unknown';l.observations[0]!.outcome='undetermined';l.summary=deriveCoverageSummary(l);assert.equal((l.summary as {activity:{nativeScans:number}}).activity.nativeScans,0);assert.equal(validateCoverageLedger(l,verify),true);});
test('deny requires finding and evidence',()=>{const l=fixture();l.observations[0]!.outcome='deny';l.summary=deriveCoverageSummary(l);assert.equal(validateCoverageLedger(l,verify),false);});

test('repeat examination does not inflate scope and deny survives later pass',()=>{
  const l=fixture();
  const initial=l.rounds[0]!, first=initial.invocations[0]!;
  l.rounds.push({...initial,roundId:'second',kind:'complementary',invocations:[{...first,invocationId:'second-scan',operations:[{...first.operations[0]!,operationId:'second-native'}]}]});
  l.observations[0]!.outcome='deny';l.observations[0]!.findingRefs=['finding'];
  l.observations.push({...l.observations[0]!,invocationId:'second-scan',outcome:'pass',findingRefs:[]});
  const summary=deriveCoverageSummary(l);l.summary=summary;
  assert.equal(summary.activity.rounds,2);
  assert.equal(summary.activity.nativeScans,2);
  assert.deepEqual(summary.resultsByUnitKind.file,{pass:0,deny:1,warning:0,undetermined:0,notApplicable:0});
  assert.equal(validateCoverageLedger(l,verify),true);
});
test('reject fifth round, excessive file inventory and invalid chronology',()=>{
  const l=fixture();
  for(let i=0;i<4;i++)l.rounds.push({...l.rounds[0]!,roundId:'r'+i,kind:'complementary',invocations:[]});
  l.summary=deriveCoverageSummary(l);assert.equal(validateCoverageLedger(l,verify),false);
  const large=fixture();const unit=large.units[0]!;
  for(let i=0;i<4096;i++)large.units.push({...unit,unitId:'u'+i,inventoryRefs:[{path:'f'+i,sha256:hash}]});
  large.summary=deriveCoverageSummary(large);assert.equal(validateCoverageLedger(large,verify),false);
  const invalid=fixture();invalid.rounds[0]!.invocations[0]!.endedAt='2026-12-03T00:00:00.000Z';
  assert.equal(validateCoverageLedger(invalid,verify),false);
});
test('zero eligible and unknown applicability remain distinct',()=>{
  const l=fixture();l.units[0]!.applicability='not_applicable';l.units[0]!.reason='outside scope';l.observations=[];
  l.summary=deriveCoverageSummary(l);assert.equal(validateCoverageLedger(l,verify),true);
  assert.equal((l.summary as {coverageByUnitKind:{file:{eligible:unknown}}}).coverageByUnitKind.file.eligible,0);
  l.units[0]!.applicability='unknown';l.summary=deriveCoverageSummary(l);
  assert.equal(validateCoverageLedger(l,verify),true);
  assert.equal((l.summary as {coverageByUnitKind:{file:{eligible:unknown}}}).coverageByUnitKind.file.eligible,null);
});
test('reject malformed evidence, verifier exception and foreign inventory path',()=>{
  const l=fixture();assert.equal(validateCoverageLedger(l,()=>{throw new Error('integrity');}),false);
  l.observations[0]!.evidenceRefs=[{...evidence,sha256:'invalid'}];assert.equal(validateCoverageLedger(l,verify),false);
  const other=fixture();other.units[0]!.inventoryRefs[0]!.path='../outside';assert.equal(validateCoverageLedger(other,verify),false);
});

function storedFixture(store:EvidenceStore){
  const l=fixture(),ref=store.put(Buffer.from('native evidence'),'text/plain');
  l.rounds[0]!.invocations[0]!.evidenceRefs=[ref];
  l.rounds[0]!.invocations[0]!.operations[0]!.evidenceRefs=[ref];
  l.observations[0]!.evidenceRefs=[ref];
  l.summary=deriveCoverageSummary(l);return l;
}
test('fragment roundtrip preserves ledger and rejects tampered references',()=>{
  const store=new EvidenceStore(),writer=new CoverageFragmentStore(store),l=storedFixture(store);
  const index=writer.publish(l);
  assert.deepEqual(writer.read(index),l);
  assert.throws(()=>writer.read({...index,bytes:index.bytes+1}),/integrity/i);
  const parsed=JSON.parse(store.get(index).toString('utf8')) as {fragments:typeof index[]};
  parsed.fragments.push(parsed.fragments[0]!);
  const forged=store.put(Buffer.from(JSON.stringify(parsed)),'application/json');
  assert.throws(()=>writer.read(forged),/fragment/i);
});
test('fragment quota is shared across writers',()=>{
  const store=new EvidenceStore(),l=storedFixture(store);
  for(let i=0;i<8;i++)new CoverageFragmentStore(store).publish(l);
  assert.throws(()=>new CoverageFragmentStore(store).publish(l),/fragment limit/i);
});
test('storage exhaustion preserves previous evidence and rejects publication',()=>{
  const store=new EvidenceStore(128),l=storedFixture(store);
  const ref=l.observations[0]!.evidenceRefs[0]!;
  assert.throws(()=>new CoverageFragmentStore(store).publish(l),/Evidence limit/);
  assert.equal(store.get(ref).toString(),'native evidence');
});
test('missing native evidence prevents publication',()=>{
  assert.throws(()=>new CoverageFragmentStore(new EvidenceStore()).publish(fixture()),/Invalid coverage ledger/);
});

function acceptanceContext():CoverageAcceptanceContext {
  return {inspectionId:'inspection',objectSha256:hash,inventorySha256:hash,inspectorId:'clamav',inspectorVersion:'1.5.4',configurationSha256:hash,rulesSha256:hash,inventory:new Map([['game.js',hash]]),verifyEvidence:()=>true,verifyObservation:()=>true,verifyApplicability:()=>true,verifyOperation:()=>true};
}
test('independent acceptance binds ledger to trusted inspection and inventory',()=>{
  const l=fixture(),context=acceptanceContext();
  assert.equal(acceptCoverageLedger(l,context),true);
  assert.equal(acceptCoverageLedger(l,{...context,configurationSha256:'b'.repeat(64)}),false);
  assert.equal(acceptCoverageLedger(l,{...context,inventory:new Map([['game.js','b'.repeat(64)]])}),false);
  assert.equal(acceptCoverageLedger(l,{...context,inventory:new Map([['game.js',hash],['omitted.js',hash]])}),false);
});
test('integrity alone cannot establish semantic acceptance',()=>{
  const l=fixture(),context=acceptanceContext();
  assert.equal(validateCoverageLedger(l,context.verifyEvidence),true);
  assert.equal(acceptCoverageLedger(l,{...context,verifyObservation:()=>false}),false);
  assert.equal(acceptCoverageLedger(l,{...context,verifyApplicability:()=>false}),false);
  assert.equal(acceptCoverageLedger(l,{...context,verifyOperation:()=>false}),false);
  assert.equal(acceptCoverageLedger(l,{...context,verifyObservation:()=>{throw new Error('unavailable');}}),false);
});

test('semantic partitions contain bounded records without base64',()=>{
  const store=new EvidenceStore(),writer=new CoverageFragmentStore(store),l=storedFixture(store);
  const index=writer.publish(l);
  const parsed=JSON.parse(store.get(index).toString('utf8')) as {fragments:typeof index[]};
  assert.equal(parsed.fragments.length,4);
  assert.deepEqual(parsed.fragments.map(ref=>JSON.parse(store.get(ref).toString('utf8')).section),['header','rounds','units:file','observations:scan:file']);
  assert.ok(parsed.fragments.every(ref=>ref.bytes<=256*1024));
  assert.deepEqual(writer.read(index),l);
});

test('semantic fragments preserve interleaved observation order across rounds',()=>{
  const store=new EvidenceStore(),l=storedFixture(store),first=l.rounds[0]!.invocations[0]!;
  l.units.push({...l.units[0]!,unitId:'other',inventoryRefs:[{path:'other.js',sha256:hash}]});
  first.scopeUnitIds.push('other');
  l.rounds.push({...l.rounds[0]!,roundId:'second',kind:'complementary',invocations:[{...first,invocationId:'second',operations:[{...first.operations[0]!,operationId:'second-native'}]}]});
  const original=l.observations[0]!;
  l.observations.push({...original,invocationId:'second'},{...original,unitId:'other'},{...original,invocationId:'second',unitId:'other'});
  l.summary=deriveCoverageSummary(l);
  const writer=new CoverageFragmentStore(store);
  assert.deepEqual(writer.read(writer.publish(l)),l);
});
test('maximum file inventory splits into bounded fragments',()=>{
  const store=new EvidenceStore(),l=storedFixture(store);
  const unit=l.units[0]!,observation=l.observations[0]!;
  for(let i=1;i<4096;i++){
    const id='file'+i;
    l.units.push({...unit,unitId:id,inventoryRefs:[{path:id+'.js',sha256:hash}]});
    l.rounds[0]!.invocations[0]!.scopeUnitIds.push(id);
    l.observations.push({...observation,unitId:id});
  }
  l.summary=deriveCoverageSummary(l);
  const writer=new CoverageFragmentStore(store),index=writer.publish(l);
  const parsed=JSON.parse(store.get(index).toString('utf8')) as {fragments:typeof index[]};
  assert.ok(parsed.fragments.length>4&&parsed.fragments.length<=32);
  assert.ok(parsed.fragments.every(ref=>ref.bytes<=256*1024));
  assert.deepEqual(writer.read(index),l);
});
