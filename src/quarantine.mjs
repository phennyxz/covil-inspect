import {mkdir,open,link,unlink,readFile} from 'node:fs/promises';
import {join} from 'node:path';
import {randomUUID} from 'node:crypto';
import {sha256} from './ingestion.mjs';
export class LocalQuarantine{
 constructor(root){this.root=root;}
 async put(hash,bytes){
 if(!/^[a-f0-9]{64}$/.test(hash)||sha256(bytes)!==hash)throw Error('Hash mismatch');
 await mkdir(this.root,{recursive:true,mode:0o700});
 const target=join(this.root,hash),temp=join(this.root,'.'+randomUUID());
 const handle=await open(temp,'wx',0o600);
 try{
 try{await handle.writeFile(bytes);await handle.sync();}finally{await handle.close();}
 try{await link(temp,target);}catch(e){if(e.code!=='EEXIST')throw e;if(sha256(await readFile(target))!==hash)throw Error('Quarantine corruption');}
 }finally{await unlink(temp);}
 }
}
