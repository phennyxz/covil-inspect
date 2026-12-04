import type { EvidenceReference } from './contracts.js';
import { EvidenceStore } from './evidence-store.js';
import { validateCoverageLedger } from './coverage-contract.js';

const MAX_BYTES=256*1024, MAX_FRAGMENTS=32;
const mediaType='application/json';
const reservations=new WeakMap<EvidenceStore,number>();
interface Fragment { ordinal:number; data:string }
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
    const bytes=encode(ledger), fragments:EvidenceReference[]=[];
    // Base64 preserves UTF-8 boundaries and makes the byte ceiling deterministic.
    const chunkBytes=192*1024-128;
    const count=Math.ceil(bytes.length/chunkBytes);
    if(count>MAX_FRAGMENTS-(reservations.get(this.store)??0))throw new RangeError('Coverage fragment limit');
    for(let offset=0;offset<bytes.length;offset+=chunkBytes){
      const fragment:Fragment={ordinal:fragments.length,data:bytes.subarray(offset,offset+chunkBytes).toString('base64')};
      const payload=encode(fragment);
      if(payload.length>MAX_BYTES)throw new RangeError('Coverage fragment size');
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
    const seen=new Set<string>([indexRef.sha256]), chunks:Buffer[]=[];
    for(const [ordinal,ref] of index.fragments.entries()){
      if(!reference(ref)||seen.has(ref.sha256))throw new Error('Invalid coverage fragment reference');
      seen.add(ref.sha256);
      const fragment:unknown=JSON.parse(this.store.get(ref).toString('utf8'));
      if(!record(fragment)||!exact(fragment,['ordinal','data'])||fragment.ordinal!==ordinal||typeof fragment.data!=='string')throw new Error('Invalid coverage fragment');
      const bytes=Buffer.from(fragment.data,'base64');
      if(!bytes.length||bytes.toString('base64')!==fragment.data)throw new Error('Invalid coverage fragment encoding');
      chunks.push(bytes);
    }
    const ledger:unknown=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks)));
    if(!validateCoverageLedger(ledger,r=>!seen.has(r.sha256)&&verified(this.store,r)))throw new Error('Invalid reconstructed coverage ledger');
    return ledger;
  }
}
