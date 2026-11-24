import {createHash} from 'node:crypto';
export const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
export async function ingest(source,{quarantine,validate,maxBytes=64*1024*1024}){
 if(!Number.isSafeInteger(maxBytes)||maxBytes<1)throw TypeError('Invalid limit');
 if(typeof quarantine?.put!=='function'||typeof validate!=='function')throw TypeError('Missing ingestion adapter');
 const chunks=[];let size=0;
 for await(const chunk of source){
 if(!(chunk instanceof Uint8Array))throw TypeError('Expected bytes');
 size+=chunk.byteLength;if(size>maxBytes)throw RangeError('Package exceeds limit');
 chunks.push(Buffer.from(chunk));
 }
 if(!size)throw Error('Empty package');
 const bytes=Buffer.concat(chunks,size),packageSha256=sha256(bytes);
 await quarantine.put(packageSha256,Buffer.from(bytes));
 let validation;
 try{validation=await validate(Buffer.from(bytes));}catch{validation={status:'failed'};}
 return {packageSha256,size,status:'quarantined',validation,verdict:'undetermined'};
}
