import { Ajv2020 } from 'ajv/dist/2020.js';
import schema from '../schemas/coverage-ledger.schema.json' with { type: 'json' };
import type { EvidenceReference } from './contracts.js';

const validate = new Ajv2020({ strict: true }).compile(schema);
type State = 'pending'|'running'|'completed'|'partial'|'failed'|'skipped'|'interrupted';
type Kind = 'file'|'dependency'|'library';
type Outcome = 'pass'|'deny'|'warning'|'undetermined'|'not_applicable';
interface Unit { unitId:string; kind:Kind; inventoryRefs:{path:string;sha256:string}[]; applicability:'eligible'|'not_applicable'|'unknown'; reason:string }
interface Operation { operationId:string; kind:'probe'|'native_scan'|'internal_analysis'; state:string; startedAt:string|null; endedAt:string|null; exitCode:number|null; evidenceRefs:EvidenceReference[] }
interface Invocation { invocationId:string; startedAt:string|null; endedAt:string|null; state:State; scopeUnitIds:string[]; operations:Operation[]; evidenceRefs:EvidenceReference[] }
interface Observation { invocationId:string; unitId:string; submitted:'yes'|'no'|'unknown'; examination:'verified'|'not_examined'|'unknown'; outcome:Outcome; findingRefs:string[]; evidenceRefs:EvidenceReference[]; limitations:string[] }
interface Ledger { rounds:{roundId:string;kind:string;requestedAt:string;state:State;invocations:Invocation[]}[]; units:Unit[]; observations:Observation[]; summary:unknown; limitations:string[] }
const kinds = ['file','dependency','library'] as const;
const states = ['pending','running','completed','partial','failed','skipped','interrupted'] as const;
const unique = (items:string[]) => new Set(items).size === items.length;
const canonicalTime = (value:string|null) => value === null || (Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === value);
const ordered = (start:string|null,end:string|null) => canonicalTime(start) && canonicalTime(end) && (!start || !end || start <= end);

/** Structural projection only: does not certify evidence pertinence or policy sufficiency. */
export function deriveCoverageSummary(ledger:Ledger) {
  const invocations = ledger.rounds.flatMap(r=>r.invocations);
  const operations = invocations.flatMap(i=>i.operations);
  const byState = Object.fromEntries(states.map(s=>[s,invocations.filter(i=>i.state===s).length]));
  const activity = {rounds:ledger.rounds.filter(r=>r.invocations.length>0).length,invocations:invocations.length,nativeScans:operations.filter(o=>o.kind==='native_scan'&&o.startedAt!==null).length,probes:operations.filter(o=>o.kind==='probe'&&o.startedAt!==null).length,internalAnalyses:operations.filter(o=>o.kind==='internal_analysis'&&o.startedAt!==null).length,refused:operations.filter(o=>o.state==='refused').length,byState};
  const observations = new Map<string,Observation[]>();
  for (const o of ledger.observations) { const list=observations.get(o.unitId)??[]; list.push(o); observations.set(o.unitId,list); }
  const coverageByUnitKind:Record<string,unknown>={}, resultsByUnitKind:Record<string,unknown>={};
  let complete=ledger.limitations.length===0 && invocations.length>0 && invocations.every(i=>i.state==='completed');
  for (const kind of kinds) {
    const units=ledger.units.filter(u=>u.kind===kind);
    const eligible=units.filter(u=>u.applicability==='eligible');
    const notApplicable=units.filter(u=>u.applicability==='not_applicable').length;
    const applicabilityUnknown=units.length-eligible.length-notApplicable;
    let submittedKnown=0, examinedKnown=0, skipped=0, examinationUnknown=0, submissionUnknown=0;
    const results={pass:0,deny:0,warning:0,undetermined:0,notApplicable};
    for(const u of units) {
      const obs=observations.get(u.unitId)??[];
      if(u.applicability==='not_applicable') continue;
      if(u.applicability==='unknown') {results.undetermined++;continue;}
      if(obs.some(o=>o.submitted==='yes')) submittedKnown++;
      else if(!obs.length||obs.some(o=>o.submitted==='unknown')) submissionUnknown++;
      if(obs.some(o=>o.examination==='verified')) examinedKnown++;
      else if(obs.length&&obs.every(o=>o.examination==='not_examined')) skipped++;
      else examinationUnknown++;
      const outcome=obs.some(o=>o.outcome==='deny')?'deny':!obs.length||obs.some(o=>o.outcome==='undetermined'||o.examination!=='verified')?'undetermined':obs.some(o=>o.outcome==='warning')?'warning':'pass';
      results[outcome]++;
    }
    if(applicabilityUnknown||examinationUnknown||skipped||results.undetermined) complete=false;
    coverageByUnitKind[kind]={scope:units.length,eligible:applicabilityUnknown?null:eligible.length,eligibleKnown:eligible.length,notApplicable,applicabilityUnknown,submitted:applicabilityUnknown||submissionUnknown?null:submittedKnown,submittedKnown,examined:applicabilityUnknown||examinationUnknown?null:examinedKnown,examinedKnown,skipped,examinationUnknown};
    resultsByUnitKind[kind]=results;
  }
  return {activity,coverageByUnitKind,resultsByUnitKind,findings:new Set(ledger.observations.flatMap(o=>o.findingRefs)).size,completeness:complete?'complete':'partial'};
}

function equal(a:unknown,b:unknown):boolean {
  if(a===b)return true;
  if(!a||!b||typeof a!=='object'||typeof b!=='object')return false;
  const x=a as Record<string,unknown>,y=b as Record<string,unknown>;
  return Object.keys(x).length===Object.keys(y).length&&Object.keys(x).every(k=>Object.hasOwn(y,k)&&equal(x[k],y[k]));
}

/** Checks closed schema, identity, chronology and derived counters. Evidence callback must independently verify references. */
export function validateCoverageLedger(value:unknown, verifyEvidence:(ref:EvidenceReference)=>boolean):boolean {
  if(!validate(value))return false;
  const l=value as unknown as Ledger;
  const inv=l.rounds.flatMap(r=>r.invocations),ops=inv.flatMap(i=>i.operations);
  if(!unique(l.rounds.map(r=>r.roundId))||!unique(inv.map(i=>i.invocationId))||!unique(ops.map(o=>o.operationId))||!unique(l.units.map(u=>u.unitId)))return false;
  if(l.rounds.filter(r=>r.kind==='initial').length>1||l.rounds.filter(r=>r.kind==='complementary').length>3)return false;
  if(l.units.filter(u=>u.kind==='file').length>4096||l.units.filter(u=>u.kind!=='file').length>4096)return false;
  const units=new Map(l.units.map(u=>[u.unitId,u])), invs=new Map(inv.map(i=>[i.invocationId,i]));
  if(!unique(l.units.filter(u=>u.kind==='file').map(u=>u.inventoryRefs[0]?.path??'')))return false;
  for(const u of l.units) {
    if(!u.inventoryRefs.length||(u.kind==='file'&&u.inventoryRefs.length!==1)||(!u.reason&&u.applicability!=='eligible'))return false;
    if(u.inventoryRefs.some(r=>r.path.startsWith('/')||r.path.includes('\\')||r.path.split('/').some(p=>!p||p==='.'||p==='..')))return false;
  }
  for(const r of l.rounds) {
    if(!canonicalTime(r.requestedAt))return false;
    for(const i of r.invocations) {
      if(!ordered(i.startedAt,i.endedAt)||!unique(i.scopeUnitIds)||i.scopeUnitIds.some(id=>!units.has(id)))return false;
      if(i.startedAt&&i.startedAt<r.requestedAt)return false;
      if(['completed','partial','running'].includes(i.state)&&!i.startedAt)return false;
      if(['completed','partial','failed','skipped','interrupted'].includes(i.state)&&!i.endedAt)return false;
      for(const o of i.operations) {
        if(!ordered(o.startedAt,o.endedAt))return false;
        if(['requested','refused'].includes(o.state)&&o.startedAt!==null)return false;
        if(['started','completed'].includes(o.state)&&o.startedAt===null)return false;
        if(['completed','failed','interrupted','refused'].includes(o.state)&&o.endedAt===null)return false;
        if(o.startedAt&&(!i.startedAt||o.startedAt<i.startedAt))return false;
        if(o.endedAt&&i.endedAt&&o.endedAt>i.endedAt)return false;
        if(o.exitCode!==null&&(!o.startedAt||o.kind==='internal_analysis'))return false;
      }
    }
  }
  if(!unique(l.observations.map(o=>JSON.stringify([o.invocationId,o.unitId]))))return false;
  for(const o of l.observations) {
    const u=units.get(o.unitId),i=invs.get(o.invocationId);
    if(!u||!i||!i.scopeUnitIds.includes(o.unitId)||!unique(o.findingRefs))return false;
    if(o.examination==='verified'&&(o.submitted!=='yes'||!o.evidenceRefs.length||!i.startedAt))return false;
    if((o.outcome==='pass'||o.outcome==='warning')&&(o.examination!=='verified'||u.applicability!=='eligible'))return false;
    if(o.outcome==='deny'&&(!o.findingRefs.length||!o.evidenceRefs.length||u.applicability!=='eligible'))return false;
    if((o.outcome==='not_applicable')!==(u.applicability==='not_applicable'))return false;
  }
  const refs=[...inv.flatMap(i=>i.evidenceRefs),...ops.flatMap(o=>o.evidenceRefs),...l.observations.flatMap(o=>o.evidenceRefs)];
  try {if(refs.some(r=>!verifyEvidence(r)))return false;}catch{return false;}
  return equal(l.summary,deriveCoverageSummary(l));
}

/** Trusted context must originate independently of the ledger producer. */
export interface CoverageAcceptanceContext {
  inspectionId:string;
  objectSha256:string;
  inventorySha256:string;
  inspectorId:string;
  inspectorVersion:string;
  configurationSha256:string;
  rulesSha256:string;
  inventory:ReadonlyMap<string,string>;
  verifyEvidence:(ref:EvidenceReference)=>boolean;
  verifyObservation:(observation:Readonly<Observation>,unit:Readonly<Unit>,invocation:Readonly<Invocation>)=>boolean;
  verifyApplicability:(unit:Readonly<Unit>)=>boolean;
  verifyOperation:(operation:Readonly<Operation>,invocation:Readonly<Invocation>)=>boolean;
}

/** Acceptance is deliberately separate from parsing/storage. No default proof provider. */
export function acceptCoverageLedger(value:unknown,context:CoverageAcceptanceContext):boolean {
  try {
    if(!validateCoverageLedger(value,ref=>context.verifyEvidence(ref)))return false;
    const ledger=value as Ledger & Record<string,unknown>;
    for(const key of ['inspectionId','objectSha256','inventorySha256','inspectorId','inspectorVersion','configurationSha256','rulesSha256'] as const){
      if(ledger[key]!==context[key])return false;
    }
    const files=ledger.units.filter(u=>u.kind==='file');
    if(files.length!==context.inventory.size)return false;
    for(const unit of ledger.units){
      if(unit.inventoryRefs.some(ref=>context.inventory.get(ref.path)!==ref.sha256))return false;
      if(!context.verifyApplicability(unit))return false;
    }
    const units=new Map(ledger.units.map(u=>[u.unitId,u]));
    const invocations=new Map(ledger.rounds.flatMap(r=>r.invocations).map(i=>[i.invocationId,i]));
    for(const invocation of invocations.values()){
      for(const operation of invocation.operations)if(!context.verifyOperation(operation,invocation))return false;
    }
    for(const observation of ledger.observations){
      const unit=units.get(observation.unitId),invocation=invocations.get(observation.invocationId);
      if(!unit||!invocation||!context.verifyObservation(observation,unit,invocation))return false;
    }
    return true;
  }catch{return false;}
}
