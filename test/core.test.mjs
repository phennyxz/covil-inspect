import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign} from 'node:crypto';
import {ingest,sha256} from '../src/ingestion.mjs';
import {verifyInventory} from '../src/signature.mjs';
test('original bytes preserved',async()=>{
 const bytes=Buffer.from('sample');let stored;
 const r=await ingest([bytes],{quarantine:{put:async(h,b)=>{stored=b;assert.equal(h,sha256(bytes));}},validate:async b=>{b.fill(0);return {status:'completed'};}});
 assert.deepEqual(stored,bytes);assert.equal(r.verdict,'undetermined');
});
test('oversized input rejected before storage',async()=>{await assert.rejects(ingest([Buffer.alloc(5)],{maxBytes:4,quarantine:{put:()=>assert.fail()}}),RangeError);});
test('failure is inconclusive',async()=>{const r=await ingest([Buffer.from('x')],{quarantine:{put:async()=>{}},validate:async()=>{throw Error();}});assert.equal(r.validation.status,'failed');});
test('signature binds exact bytes, identity and active key',()=>{
 const {publicKey,privateKey}=generateKeyPairSync('ed25519');
 const raw=publicKey.export({format:'der',type:'spki'}).subarray(-32);
 const inventoryBytes=Buffer.from('{}');
 const signature=sign(null,Buffer.concat([Buffer.from('SDP-INTEGRITY-v1\n'),inventoryBytes]),privateKey).toString('base64url');
 const input={inventoryBytes,signature,publicKey:raw.toString('base64url'),keyId:'ed25519-sha256:'+sha256(raw),state:'active',subjectId:'a',creatorId:'a'};
 assert.equal(verifyInventory(input),true);
 for(const change of [{state:'revoked'},{creatorId:'b'},{inventoryBytes:Buffer.from('{ }')},{keyId:'wrong'}])assert.equal(verifyInventory({...input,...change}),false);
});
