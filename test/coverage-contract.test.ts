import { test } from 'node:test';
import assert from 'node:assert/strict';
import { deriveCoverageSummary, validateCoverageLedger } from '../src/deterministic/coverage-contract.js';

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
