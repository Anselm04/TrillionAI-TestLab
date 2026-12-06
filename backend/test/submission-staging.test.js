import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,realpath,readFile,readdir,lstat,rm,chmod} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
import {stageSubmission} from '../src/submission-staging.js';
const bytes=Buffer.from('verified source');
const entry={path:'src/index.js',type:'file',bytes:bytes.length,sha256:createHash('sha256').update(bytes).digest('hex')};
async function fixture(t){
 const root=await realpath(await mkdtemp(join(tmpdir(),'testlab-intake-')));
 t.after(()=>rm(root,{recursive:true,force:true}));
 return {root,tenantId:'tenant-a',entries:[entry],readChunks:async function*(){yield bytes.subarray(0,4);yield bytes.subarray(4);}};
}
test('publish only complete digest-verified private source trees',async t=>{
 const options=await fixture(t),result=await stageSubmission(options);
 assert.equal(result.tenantId,'tenant-a');
 assert.deepEqual(await readdir(options.root),[result.id]);
 const path=join(options.root,result.id,'source',entry.path);
 assert.deepEqual(await readFile(path),bytes);
 assert.equal((await lstat(path)).mode&0o777,0o400);
 const manifest=JSON.parse(await readFile(join(options.root,result.id,'manifest.json'),'utf8'));
 assert.equal(manifest.revisionSha256,result.revisionSha256);
 assert.equal(manifest.entries[0].sha256,entry.sha256);
});
test('reject and remove partial uploads, excess bytes and digest mismatches',async t=>{
 const options=await fixture(t);
 for(const [payload,error] of [[Buffer.alloc(1),/digest mismatch/],[Buffer.alloc(bytes.length),/digest mismatch/],[Buffer.alloc(bytes.length+1),/content limit/]]){
  await assert.rejects(stageSubmission({...options,readChunks:async function*(){yield payload;}}),error);
  assert.deepEqual(await readdir(options.root),[]);
 }
 await assert.rejects(stageSubmission({...options,readChunks:async function*(){yield bytes.subarray(0,4);throw Error('disconnected');}}),/disconnected/);
 assert.deepEqual(await readdir(options.root),[]);
});
test('capacity refusal, cancellation and unsafe intake roots fail closed',async t=>{
 const options=await fixture(t);
 let calls=0;
 await assert.rejects(stageSubmission({...options,checkCapacity:async()=>++calls<3}),/capacity unavailable/);
 assert.deepEqual(await readdir(options.root),[]);
 const controller=new AbortController();
 await assert.rejects(stageSubmission({...options,signal:controller.signal,readChunks:async function*(){controller.abort();yield bytes;}}),{name:'AbortError'});
 assert.deepEqual(await readdir(options.root),[]);
 await chmod(options.root,0o755);
 await assert.rejects(stageSubmission(options),/Private intake root/);
 assert.deepEqual(await readdir(options.root),[]);
});
