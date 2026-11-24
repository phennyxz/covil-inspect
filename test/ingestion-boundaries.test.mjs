import test from 'node:test';
import assert from 'node:assert/strict';
import {ingest,sha256} from '../src/ingestion.mjs';
test('ingestion rejects missing adapters before reading input',async()=>{
 let read=false;async function* source(){read=true;yield Buffer.from('a');}
 await assert.rejects(ingest(source(),{quarantine:{put:async()=>{}}}),TypeError);
 assert.equal(read,false);
});
test('ingestion preserves bytes across empty chunks and mutable adapters',async()=>{
 const input=Buffer.from('abc');let stored;
 const result=await ingest([Buffer.alloc(0),input,Buffer.alloc(0)],{maxBytes:3,quarantine:{put:async(hash,bytes)=>{stored=Buffer.from(bytes);bytes.fill(0);}},validate:async bytes=>{assert.deepEqual(bytes,input);bytes.fill(0);return {status:'completed'};}});
 assert.deepEqual(stored,input);assert.equal(result.packageSha256,sha256(input));assert.equal(result.verdict,'undetermined');
});
