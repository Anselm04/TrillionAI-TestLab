import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,realpath,rm,mkdir,readdir} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
import {SubmissionAdmission} from '../src/submission-admission.js';
import {admitAndStageSubmission} from '../src/submission-intake.js';
const payload=Buffer.from('abc');
const entries=[{path:'src/a.js',type:'file',bytes:3,sha256:createHash('sha256').update(payload).digest('hex')}];
async function fixture(t){
 const base=await realpath(await mkdtemp(join(tmpdir(),'intake-integration-')));
 const root=join(base,'uploads');await mkdir(root,{mode:0o700});
 const admission=new SubmissionAdmission(join(base,'admission.sqlite'),{tenantBytes:3,globalBytes:6,tenantCount:1,globalCount:2});
 t.after(async()=>{admission.close();await rm(base,{recursive:true,force:true});});
 return {root,admission,tenantId:'a',entries,readChunks:async function*(){yield payload;}};
}
test('verified intake binds staged source to tenant and rejects over-budget reads before opening stream',async t=>{
 const options=await fixture(t);
 const result=await admitAndStageSubmission(options);
 assert.equal(result.state,'STAGED');
 assert.equal(options.admission.get('a',result.id).stagedId,result.stagedId);
 assert.equal(options.admission.get('b',result.id),null);
 let read=false;
 await assert.rejects(admitAndStageSubmission({...options,readChunks:async function*(){read=true;yield payload;}}),/budget exceeded/);
 assert.equal(read,false);
 assert.deepEqual(await readdir(options.root),[result.stagedId]);
});
test('corrupted upload retains budget and cannot publish source',async t=>{
 const options=await fixture(t);
 await assert.rejects(admitAndStageSubmission({...options,readChunks:async function*(){yield Buffer.from('bad');}}),/digest mismatch/);
 assert.deepEqual(await readdir(options.root),[]);
 await assert.rejects(admitAndStageSubmission(options),/budget exceeded/);
});
test('pre-cancelled request does not reserve capacity',async t=>{
 const options=await fixture(t),controller=new AbortController();
 controller.abort();
 await assert.rejects(admitAndStageSubmission({...options,signal:controller.signal}),{name:'AbortError'});
 assert.equal((await admitAndStageSubmission(options)).state,'STAGED');
});
