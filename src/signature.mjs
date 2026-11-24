import {createPublicKey,verify} from 'node:crypto';
import {sha256} from './ingestion.mjs';
function decode(value,size){
 if(typeof value!=='string'||!/^[A-Za-z0-9_-]+$/.test(value))throw Error('Invalid encoding');
 const bytes=Buffer.from(value,'base64url');
 if(bytes.length!==size||bytes.toString('base64url')!==value)throw Error('Invalid encoding');
 return bytes;
}
// Normalized CA adapter supplies raw public key, state and subject identity.
export function verifyInventory({inventoryBytes,keyId,signature,publicKey,state,subjectId,creatorId}){
 if(state!=='active'||typeof subjectId!=='string'||!subjectId||subjectId!==creatorId)return false;
 try{
 const raw=decode(publicKey,32),sig=decode(signature,64);
 if(keyId!=='ed25519-sha256:'+sha256(raw))return false;
 const key=createPublicKey({key:Buffer.concat([Buffer.from('302a300506032b6570032100','hex'),raw]),format:'der',type:'spki'});
 return verify(null,Buffer.concat([Buffer.from('SDP-INTEGRITY-v1\n'),Buffer.from(inventoryBytes)]),key,sig);
 }catch{return false;}
}
