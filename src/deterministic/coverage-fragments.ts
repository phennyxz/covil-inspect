import type { EvidenceReference } from './contracts.js';
import { EvidenceStore } from './evidence-store.js';
import { validateCoverageLedger } from './coverage-contract.js';

const MAX_BYTES=256*1024, MAX_FRAGMENTS=32;
const mediaType='application/json';
const reservations=new WeakMap<EvidenceStore,number>();
interface Fragment { ordinal:number; section:string; records:unknown[] }
interface Index { schemaVersion:'covil.coverage-index/0.1'; fragments:EvidenceReference[] }
function encode(value:unknown):Buffer {return Buffer.from(JSON.stringify(value),'utf8');}
function record(value:unknown):value is Record<string,unknown> {return !!value&&typeof value==='object'&&!Array.isArray(value);}
function exact(value:Record<string,unknown>,keys:string[]):boolean {return Object.keys(value).length===keys.length&&keys.every(k=>Object.hasOwn(value,k));}
function reference(value:unknown):value is EvidenceReference {
  return record(value)&&exact(value,['sha256','bytes','mediaType','private'])&&typeof value.sha256==='string'&&/^[a-f0-9]{64}$/.test(value.sha256)&&typeof value.bytes==='number'&&Number.isSafeInteger(value.bytes)&&value.bytes>0&&value.bytes<=MAX_BYTES&&value.mediaType===mediaType&&value.private===true;
}
function verified(store:EvidenceStore,ref:EvidenceReference):boolean {try{store.get(ref);return true;}catch{return false;}}

/** One writer per inspection; failed writes retain consumed evidence budget. */
export class CoverageFragmentStore {
  constructor(private readonly store:EvidenceStore){}
  publish(ledger:unknown):EvidenceReference {
    if(!validateCoverageLedger(ledger,r=>verified(this.store,r)))throw new Error('Invalid coverage ledger');
    const {rounds,units,observations,...header}=ledger as {rounds:Record<string,unknown>[];units:Record<string,unknown>[];observations:Record<string,unknown>[]};
    const fragments:EvidenceReference[]=[], pending:Buffer[]=[];
    const kinds=new Map(units.map(u=>[u.unitId,u.kind]));
    const groups=new Map<string,unknown[]>();
    const add=(section:string,value:unknown)=>{const list=groups.get(section)??[];list.push(value);groups.set(section,list);};
    add('header',header);
    for(const round of rounds)add('rounds',round);
    for(const [position,unit] of units.entries())add('units:'+String(unit.kind),{position,value:unit});
    for(const [position,observation] of observations.entries())add('observations:'+String(observation.invocationId)+':'+String(kinds.get(observation.unitId)),{position,value:observation});
    for(const [section,records] of groups){
      let batch:unknown[]=[];
      const flush=()=>{if(batch.length){pending.push(encode({ordinal:pending.length,section,records:batch}));batch=[];}};
      for(const record of records){
        if(encode({ordinal:pending.length,section,records:[...batch,record]}).length>MAX_BYTES)flush();
        batch.push(record);
        if(encode({ordinal:pending.length,section,records:batch}).length>MAX_BYTES)throw new RangeError('Coverage fragment size');
      }
      flush();
    }
    if(pending.length>MAX_FRAGMENTS-(reservations.get(this.store)??0))throw new RangeError('Coverage fragment limit');
    for(const payload of pending){
      const ref=this.store.put(payload,mediaType);reservations.set(this.store,(reservations.get(this.store)??0)+1);fragments.push(ref);
    }
    const index:Index={schemaVersion:'covil.coverage-index/0.1',fragments};
    const payload=encode(index);
    if(payload.length>MAX_BYTES)throw new RangeError('Coverage index size');
    return this.store.put(payload,mediaType);
  }
  read(indexRef:EvidenceReference):unknown {
    if(!reference(indexRef))throw new Error('Invalid coverage index reference');
    const index:unknown=JSON.parse(this.store.get(indexRef).toString('utf8'));
    if(!record(index)||!exact(index,['schemaVersion','fragments'])||index.schemaVersion!=='covil.coverage-index/0.1'||!Array.isArray(index.fragments)||index.fragments.length<1||index.fragments.length>MAX_FRAGMENTS)throw new Error('Invalid coverage index');
    const seen=new Set<string>([indexRef.sha256]), sections:Fragment[]=[];
    for(const [ordinal,ref] of index.fragments.entries()){
      if(!reference(ref)||seen.has(ref.sha256))throw new Error('Invalid coverage fragment reference');
      seen.add(ref.sha256);
      const fragment:unknown=JSON.parse(this.store.get(ref).toString('utf8'));
      if(!record(fragment)||!exact(fragment,['ordinal','section','records'])||fragment.ordinal!==ordinal||typeof fragment.section!=='string'||!Array.isArray(fragment.records)||!fragment.records.length)throw new Error('Invalid coverage fragment');
      sections.push(fragment as unknown as Fragment);
    }
    const headers=sections.filter(f=>f.section==='header').flatMap(f=>f.records);
    if(headers.length!==1||!record(headers[0]))throw new Error('Invalid coverage header');
    const rounds:unknown[]=[],unitRecords:unknown[]=[],observationRecords:unknown[]=[];
    const unpack=(items:unknown[]):Record<string,unknown>[]=>{
      const ordered:Record<string,unknown>[]=[];const seen=new Set<number>();
      for(const item of items){if(!record(item)||!exact(item,['position','value'])||typeof item.position!=='number'||!Number.isSafeInteger(item.position)||item.position<0||item.position>=items.length||seen.has(item.position)||!record(item.value))throw new Error('Invalid coverage record position');seen.add(item.position);ordered[item.position]=item.value;}
      return ordered;
    };
    for(const f of sections){
      if(f.section==='header')continue;
      if(f.section==='rounds')rounds.push(...f.records);
      else if(/^units:(file|dependency|library)$/.test(f.section)){
        if(f.records.some(r=>!record(r)||!record(r.value)||f.section!=='units:'+String(r.value.kind)))throw new Error('Invalid coverage unit section');
        unitRecords.push(...f.records);
      }else if(f.section.startsWith('observations:'))observationRecords.push(...f.records);
      else throw new Error('Invalid coverage section');
    }
    const units=unpack(unitRecords),observations=unpack(observationRecords);
    const kinds=new Map(units.map(u=>[u.unitId,u.kind]));
    for(const f of sections.filter(f=>f.section.startsWith('observations:'))){
      if(f.records.some(r=>!record(r)||!record(r.value)||f.section!=='observations:'+String(r.value.invocationId)+':'+String(kinds.get(r.value.unitId))))throw new Error('Invalid coverage observation section');
    }
    const ledger:unknown={...headers[0],rounds,units,observations};
    if(!validateCoverageLedger(ledger,r=>!seen.has(r.sha256)&&verified(this.store,r)))throw new Error('Invalid reconstructed coverage ledger');
    return ledger;
  }
}
