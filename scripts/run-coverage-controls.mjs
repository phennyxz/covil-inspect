import assert from 'node:assert/strict';
import { createHash, createPublicKey, randomUUID } from 'node:crypto';
import { mkdtemp, rm, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { CONTROL_SPECS, CONTROL_TEST_PUBLIC_KEY_DER, CONTROL_009_TOKEN, CONTROL_KEY_ID, createControl } from './control-vlgs.mjs';
import { ingest } from '../dist/src/ingest.js';
import { analyzeReadyObject } from '../dist/src/deterministic/local-round.js';
import { CoverageFragmentStore } from '../dist/src/deterministic/coverage-fragments.js';
import { deriveCoverageSummary } from '../dist/src/deterministic/coverage-contract.js';

const ids=['clamav','yara','osv-scanner','gitleaks','retirejs','semgrep'];
const positives=['CTRL-006','CTRL-007','CTRL-008','CTRL-009','CTRL-010','CTRL-011'];
const json=value=>Buffer.from(JSON.stringify(value));
const selected=process.argv.slice(2);
if(selected.length>1||selected.some(id=>!ids.includes(id))||process.env.COVIL_COVERAGE_REAL!=='1'||process.getuid?.()===0){
  console.error('Use bash scripts/run-coverage-controls.sh [inspector] como usuário comum.');
  process.exit(2);
}
const env=process.env;
const publicKey=createPublicKey({key:CONTROL_TEST_PUBLIC_KEY_DER,format:'der',type:'spki'});
const options={
  externalTools:{
    clamav:{databaseDirectory:env.COVIL_CLAMAV_DB??'',certificateDirectory:env.COVIL_CLAMAV_CERTS??''},
    osv:{databaseDirectory:env.COVIL_OSV_DB??''},gitleaks:true,
    retirejs:{databaseDirectory:env.COVIL_RETIRE_DB??''},
    semgrep:{rulesFile:env.COVIL_SEMGREP_RULES??'',license:env.COVIL_SEMGREP_RULES_LICENSE??''}},
  yaraRules:{path:env.COVIL_YARA_RULES??'',license:env.COVIL_YARA_RULES_LICENSE??''}
};
const benign=CONTROL_SPECS[0];
const cleanPayload=id=>id==='osv-scanner'?
  [['package.json',json({name:'covil-control-clean',version:'1.0.0',private:true,dependencies:{minimist:'1.2.8'}})],
   ['package-lock.json',json({name:'covil-control-clean',version:'1.0.0',lockfileVersion:3,requires:true,packages:{'':{name:'covil-control-clean',version:'1.0.0',dependencies:{minimist:'1.2.8'}},'node_modules/minimist':{version:'1.2.8'}}})]]:
  id==='retirejs'?[['assets/jquery-3.7.1.min.js',Buffer.from('/* jQuery JavaScript Library v3.7.1 */\n')]]:
  id==='semgrep'?[['src/clean.js',Buffer.from('const answer = 42;\n')]]:
  [['assets/clean.txt',Buffer.from('A benign control file.\n')]];
const safe=value=>String(value??'unknown').replace(/[^A-Za-z0-9_.:-]/g,'_').slice(0,128);
async function run(id,mode,spec){
  const dir=await mkdtemp(join(tmpdir(),'covil-coverage-control-'));
  let diagnostic={inspector:id,control:mode};
  try{
    const bytes=createControl(spec);
    const ingestion=await ingest([bytes],dir,{lookup:async keyId=>keyId===CONTROL_KEY_ID?{status:'found',state:'active',subjectId:'subject:covil-inspect-control-test',publicKey}:{status:'unknown'}});
    assert.equal(ingestion.status,'ready','ingestion');
    const abort=new AbortController();
    // Failure control: reject the native scan before launch, not a fabricated scanner error.
    // Use a missing trusted configuration for tools with one; Gitleaks gets a zero-process budget.
    const opts=structuredClone(options);
    if(id==='yara')opts.yaraRules={path:resolve('test/controls/rules/CTRL-007.yar'),license:'MIT'};
    if(mode==='failure'){
      const missing=join(dir,'missing-configuration');
      if(id==='clamav')opts.externalTools.clamav.databaseDirectory=missing;
      if(id==='yara')opts.yaraRules.path=missing;
      if(id==='osv-scanner')opts.externalTools.osv.databaseDirectory=missing;
      if(id==='retirejs')opts.externalTools.retirejs.databaseDirectory=missing;
      if(id==='semgrep')opts.externalTools.semgrep.rulesFile=missing;
      if(id==='gitleaks'){
        const { InspectionBudget }=await import('../dist/src/deterministic/budget.js');
        opts.budget=new InspectionBudget({wallMs:600_000,configReadBytes:2*1024*1024*1024,processes:1,configEntries:20_000});
        opts.budget.claimProcess();
      }
    }
    const round=await analyzeReadyObject(ingestion,dir,abort.signal,{...opts,onlyInspector:id,inspectionId:randomUUID()});
    const result=round.results[0];
    diagnostic={...diagnostic,state:result.status,exitCode:result.exitCode??null,findings:result.findings.length,limitations:result.limitations.map(safe)};
    assert.equal(result.inspector,id,'inspector_identity');
    for(const ref of round.evidenceStore.listReferences()){
      const data=round.evidenceStore.get(ref);
      assert.equal(createHash('sha256').update(data).digest('hex'),ref.sha256,'evidence_hash');
      if(id==='gitleaks')for(let i=0;i<=CONTROL_009_TOKEN.length-8;i++)assert.ok(!data.includes(Buffer.from(CONTROL_009_TOKEN.slice(i,i+8))),'secret_redaction');
    }
    if(id==='retirejs'&&result.status==='failed'&&result.limitations.includes('invalid_tool_output')&&result.evidence[0]){
      // Report only the shape of the synthetic fixture's native JSON, never arbitrary content.
      try{const raw=JSON.parse(round.evidenceStore.get(result.evidence[0]).toString('utf8'));const entries=Array.isArray(raw)?raw:raw?.data;diagnostic.nativeShape={root:Array.isArray(raw)?'array':typeof raw,errors:Array.isArray(raw?.errors)?raw.errors.length:null,messages:Array.isArray(raw?.messages)?raw.messages.length:null,entries:Array.isArray(entries)?entries.slice(0,8).map(entry=>({results:Array.isArray(entry?.results)?entry.results.slice(0,8).map(item=>({component:typeof item?.component,version:typeof item?.version,detection:typeof item?.detection,vulnerabilities:item?.vulnerabilities===undefined?'absent':Array.isArray(item.vulnerabilities)?'array':typeof item.vulnerabilities})):typeof entry?.results})):null};}catch{diagnostic.nativeShape='invalid_json';}
    }
    const index=result.evidence.at(-1);
    const ledger=new CoverageFragmentStore(round.evidenceStore).read(index);
    assert.equal(ledger.objectSha256,ingestion.receipt.sha256,'ledger_object');
    assert.equal(ledger.inspectorId,id,'ledger_inspector');
    assert.deepEqual(ledger.summary,deriveCoverageSummary(ledger),'ledger_summary');
    diagnostic={...diagnostic,coverage:ledger.summary.coverageByUnitKind,results:ledger.summary.resultsByUnitKind,activity:ledger.summary.activity};
    if(mode==='failure'){
      assert.equal(result.status,'failed','expected_failure');
      assert.ok(ledger.observations.every(o=>o.submitted!=='yes'&&o.outcome==='undetermined'),'failure_not_coverage');
    }else{
      assert.notEqual(result.status,'failed','operational_failure');
      assert.ok(ledger.summary.activity.nativeScans>=1,'native_scan_missing');
      if(mode==='positive'){
        assert.ok(result.findings.some(f=>f.kind===spec.expected.category&&f.location.path===spec.expected.path),'expected_detection_missing');
        const unit=ledger.units.find(u=>u.kind==='file'&&u.inventoryRefs[0].path===spec.expected.path);
        assert.ok(unit&&ledger.observations.some(o=>o.unitId===unit.unitId&&o.findingRefs.length>0),'finding_not_reconciled');
      }else assert.equal(result.findings.length,0,'unexpected_detection');
      assert.ok(ledger.observations.every(o=>o.outcome!=='pass'&&o.outcome!=='deny'),'unsupported_policy_outcome');
    }
    assert.ok((await readFile(join(dir,ingestion.receipt.quarantineId))).equals(bytes),'original_unchanged');
    return {...diagnostic,test:'PASS'};
  }catch(error){
    return {...diagnostic,test:'FAIL',check:error?.code==='ERR_ASSERTION'?safe(error.message.split('\n')[0]):safe(error?.name)};
  }finally{await rm(dir,{recursive:true,force:true});}
}
const results=[];
for(const id of selected.length?selected:ids){
  const positive=CONTROL_SPECS.find(s=>s.id===positives[ids.indexOf(id)]);
  const negative={...benign,payload:cleanPayload(id)};
  for(const [mode,spec] of [['positive',positive],['negative',negative],['failure',negative]]){
    const result=await run(id,mode,spec);
    results.push(result);
    console.log(JSON.stringify(result));
  }
}
const passed=results.filter(r=>r.test==='PASS').length;
console.log(JSON.stringify({suite:'COV-004',total:results.length,passed,failed:results.length-passed,gemini:false}));
process.exitCode=passed===results.length?0:1;
