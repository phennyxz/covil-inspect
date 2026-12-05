import { createHash } from 'node:crypto';
import { deriveCoverageSummary, validateCoverageLedger } from './coverage-contract.js';
import type { ActivityRecord } from './activity.js';
import type { EvidenceReference, InspectorResult } from './contracts.js';
import { EvidenceStore } from './evidence-store.js';
import { extractNativeCoverage } from './external-coverage.js';
import { strictJson, validateSdp } from '../sdp.js';

const hash=(bytes:Uint8Array|string)=>createHash('sha256').update(bytes).digest('hex');
type LedgerInput=Parameters<typeof deriveCoverageSummary>[0];
export type CoverageMatrixLedger=LedgerInput & {
  schemaVersion:'covil.coverage-ledger/0.1';
  inspectionId:string; objectSha256:string; inventorySha256:string;
  inspectorId:InspectorResult['inspector']; inspectorVersion:string;
  configurationSha256:string; rulesSha256:string;
};
export interface MatrixInvocation {
  roundId:string; kind:'initial'|'complementary'; invocationId:string;
  startedAt:string; endedAt:string; scope:readonly string[];
  result:InspectorResult; operations:readonly ActivityRecord[];
  activityEvidence:EvidenceReference;
}

/** Revalidate the signed inventory bytes and payload; control files are bound by the object hash, not the signed payload list. */
export function coverageInventory(files:ReadonlyMap<string,Buffer>,expectedSha256:string){
  const validated=validateSdp(new Map(files));
  if(hash(validated.inventoryBytes)!==expectedSha256)throw new Error('Coverage inventory identity mismatch');
  const entries=(strictJson(validated.inventoryBytes) as {files:{path:string;sha256:string}[]}).files;
  const inventory=new Map(entries.map(entry=>[entry.path,entry.sha256]));
  for(const path of ['integrity.json','signature.json']){const bytes=files.get(path);if(bytes)inventory.set(path,hash(bytes));}
  return inventory;
}

/** Builds observations without promoting aggregate counts or native matches to security conclusions. */
export class CoverageMatrix {
  private readonly inventory:ReadonlyMap<string,string>;
  private readonly partitions=new Map<string,CoverageMatrixLedger>();
  private readonly invocationIds=new Set<string>();
  constructor(private readonly inspectionId:string,private readonly objectSha256:string,private readonly inventorySha256:string,files:ReadonlyMap<string,Buffer>,private readonly evidence:EvidenceStore){
    this.inventory=coverageInventory(files,inventorySha256);
  }
  append(input:MatrixInvocation):CoverageMatrixLedger{
    const r=input.result;
    if(r.inputSha256!==this.objectSha256||this.invocationIds.has(input.invocationId))throw new Error('Coverage invocation identity mismatch');
    if(new Set(input.scope).size!==input.scope.length||input.scope.some(path=>!this.inventory.has(path)))throw new Error('Coverage scope mismatch');
    if(input.kind==='complementary'&&input.scope.length>12)throw new Error('Coverage complementary scope limit');
    const verify=(ref:EvidenceReference)=>{try{this.evidence.get(ref);return true;}catch{return false;}};
    if(!verify(input.activityEvidence)||r.evidence.some(ref=>!verify(ref)))throw new Error('Coverage evidence unavailable');
    const activity=strictJson(this.evidence.get(input.activityEvidence)) as Record<string,unknown>;
    if(activity.schemaVersion!=='covil.activity/0.1'||activity.inspectionId!==this.inspectionId||activity.objectSha256!==this.objectSha256||activity.roundId!==input.roundId||activity.invocationId!==input.invocationId||activity.inspectorId!==r.inspector||JSON.stringify(activity.operations)!==JSON.stringify(input.operations))throw new Error('Coverage activity evidence mismatch');
    const key=JSON.stringify([r.inspector,r.version,r.configurationSha256,r.rulesSha256]);
    const previous=this.partitions.get(key);
    const ledger:CoverageMatrixLedger=previous?structuredClone(previous):{
      schemaVersion:'covil.coverage-ledger/0.1',inspectionId:this.inspectionId,objectSha256:this.objectSha256,inventorySha256:this.inventorySha256,
      inspectorId:r.inspector,inspectorVersion:r.version,configurationSha256:r.configurationSha256,rulesSha256:r.rulesSha256,
      rounds:[],units:[...this.inventory].map(([path,sha256])=>({unitId:hash(JSON.stringify([path,sha256])),kind:'file',inventoryRefs:[{path,sha256}],applicability:'unknown',reason:'inspector_applicability_not_verified'})),
      observations:[],summary:null,limitations:['individual_coverage_not_verified',...(r.inspector==='osv-scanner'||r.inspector==='retirejs'?['domain_unit_inventory_not_verified']:[])]};
    const scope=new Set(input.scope);
    const scans=input.operations.filter(op=>op.kind==='native_scan');
    const scanConfirmed=(r.status==='partial'||r.status==='completed')&&typeof r.exitCode==='number'&&[0,1].includes(r.exitCode)&&scans.length===1&&scans.every(op=>op.inspectorId===r.inspector&&op.nativeExecution==='confirmed'&&op.state==='completed'&&op.startedAt!==null&&op.exitCode===r.exitCode);
    const currentDomainIds=new Set<string>();
    // The adapters retain native stdout as their first reference, except Gitleaks,
    // whose first reference is exclusively the sanitized normalized findings.
    const native=(r.status==='completed'||r.status==='partial'||(r.inspector==='semgrep'&&r.status==='failed'&&r.exitCode!==undefined&&r.exitCode!==null))&&r.evidence[0]&&r.inspector!=='covil-ast'&&r.inspector!=='text'?r.evidence[0]:undefined;
    const details=native?extractNativeCoverage(r.inspector,this.evidence.get(native),scope):undefined;
    const reportAccepted=scanConfirmed&&!!details&&!details.limitations.includes('native_metadata_unavailable_or_invalid')&&!details.limitations.includes('native_analysis_errors_reported');
    let detailsRef:EvidenceReference|undefined;
    if(details){
      detailsRef=this.evidence.put(Buffer.from(JSON.stringify({schemaVersion:'covil.native-coverage/0.1',inspectorId:r.inspector,invocationId:input.invocationId,objectSha256:this.objectSha256,source:native,...details})),'application/json');
      for(const domain of details.units){
        const sha256=this.inventory.get(domain.path);
        if(!sha256)throw new Error('Domain unit outside inventory');
        const unitId=hash(JSON.stringify([domain.kind,domain.path,sha256,domain.ecosystem,domain.name,domain.version]));
        currentDomainIds.add(unitId);
        if(!ledger.units.some(u=>u.unitId===unitId))ledger.units.push({unitId,kind:domain.kind,inventoryRefs:[{path:domain.path,sha256}],applicability:reportAccepted?'eligible':'unknown',reason:JSON.stringify([domain.ecosystem,domain.name,domain.version])});
      }
    }
    // A reported source path does not prove rule execution or complete examination.
    const reported=new Set(details?.reportedFiles??[]);
    const excluded=new Set(details?.excludedFiles??[]);
    const statesByPath=new Map<string,Set<string>>();
    for(const file of details?.files??[]){const states=statesByPath.get(file.path)??new Set<string>();states.add(file.state);statesByPath.set(file.path,states);}
    // ClamAV is an all-file inspector; other tools need positive evidence of applicability.
    for(const unit of ledger.units){
      if(unit.kind==='file'&&r.inspector==='clamav'){unit.applicability='eligible';unit.reason='all_files_in_clamav_scope';}
      else if(reportAccepted&&unit.kind==='file'&&(r.inspector==='yara'||r.inspector==='gitleaks'||r.inspector==='semgrep')&&reported.has(unit.inventoryRefs[0]!.path)){unit.applicability='eligible';unit.reason='native_file_reported_by_confirmed_scan';}
      else if(reportAccepted&&unit.kind!=='file'&&currentDomainIds.has(unit.unitId))unit.applicability='eligible';
    }
    const units=ledger.units.filter(u=>scope.has(u.inventoryRefs[0]!.path));
    const operations=input.operations.map(op=>{
      if(op.inspectorId!==r.inspector)throw new Error('Coverage operation inspector mismatch');
      return {operationId:op.operationId,kind:op.kind,state:op.state,startedAt:op.startedAt,endedAt:op.endedAt,exitCode:op.startedAt===null?null:op.exitCode,evidenceRefs:[input.activityEvidence]};
    });
    if(input.operations.some(op=>op.nativeExecution==='unknown')&&!ledger.limitations.includes('native_execution_count_is_lower_bound'))ledger.limitations.push('native_execution_count_is_lower_bound');
    let round=ledger.rounds.find(item=>item.roundId===input.roundId);
    if(round&&round.kind!==input.kind)throw new Error('Coverage round identity mismatch');
    if(!round){round={roundId:input.roundId,kind:input.kind,requestedAt:input.startedAt,state:'partial',invocations:[]};ledger.rounds.push(round);}
    const invocation={invocationId:input.invocationId,startedAt:input.startedAt,endedAt:input.endedAt,state:r.status,scopeUnitIds:units.map(u=>u.unitId),operations,evidenceRefs:[...r.evidence,...(detailsRef?[detailsRef]:[])],limitations:[...new Set([...r.limitations,...(details?.limitations??[])])]};
    round.invocations.push(invocation);
    for(const unit of units){
      const path=unit.inventoryRefs[0]!.path;
      const findings=unit.kind==='file'&&r.status==='partial'?r.findings.filter(f=>f.location.path===path):[];
      const findingRefs=[...new Set(findings.map(f=>hash(JSON.stringify([r.inspector,f.kind,f.value,f.location.path,f.location.line??null,f.location.column??null]))))];
      const nativeStates=unit.kind==='file'?statesByPath.get(path):undefined;
      // Submission is distinct from examination: only confirmed native reports establish it.
      const submitted=reportAccepted&&(unit.kind==='file'?reported.has(path)&&!excluded.has(path):currentDomainIds.has(unit.unitId));
      const notExamined=reportAccepted&&unit.kind==='file'&&excluded.has(path)&&!reported.has(path)&&!nativeStates?.has('error');
      ledger.observations.push({invocationId:input.invocationId,unitId:unit.unitId,submitted:submitted?'yes':notExamined?'no':'unknown',examination:notExamined?'not_examined':'unknown',outcome:'undetermined',findingRefs,evidenceRefs:[...(findingRefs.length&&r.evidence[0]?[r.evidence[0]]:[]),...(detailsRef?[detailsRef]:[])],limitations:['individual_coverage_not_verified',...(!reportAccepted?['native_submission_gate_not_satisfied']:[]),...(unit.kind==='file'&&reported.has(path)?['native_path_reported']:[]),...(unit.kind==='file'&&excluded.has(path)?['native_exclusion_reported']:[]),...(currentDomainIds.has(unit.unitId)?['native_domain_identity_reported']:[]),...[...(nativeStates??[])].map(state=>'native_file_'+state)]});
    }
    ledger.summary=deriveCoverageSummary(ledger);
    if(!validateCoverageLedger(ledger,verify))throw new Error('Invalid coverage matrix');
    this.partitions.set(key,ledger);this.invocationIds.add(input.invocationId);
    return structuredClone(ledger);
  }
  snapshot():CoverageMatrixLedger[]{return [...this.partitions.values()].map(ledger=>structuredClone(ledger));}
}
