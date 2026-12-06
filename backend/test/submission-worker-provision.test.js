import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,realpath,mkdir,rm,readFile,readdir,chmod,writeFile,stat} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createHash,randomUUID} from 'node:crypto';
import {SubmissionAdmission} from '../src/submission-admission.js';
import {admitAndStageSubmission} from '../src/submission-intake.js';
import {provisionSubmissionProject} from '../src/submission-worker-provision.js';
import {resolveSubmissionExecution} from '../src/submission-execution-gate.js';
import {nodeProfileDefinition} from '../src/node-execution-review.js';
async function fixture(t){
 const base=await realpath(await mkdtemp(join(tmpdir(),'testlab-provision-')));
 const [intakeRoot,workspaceRoot,scratchRoot]=['intake','workspace','scratch'].map(p=>join(base,p));
 for(const root of [intakeRoot,workspaceRoot,scratchRoot])await mkdir(root,{mode:0o700});
 const admission=new SubmissionAdmission(join(base,'admission.sqlite'));
 t.after(async()=>{admission.close();await rm(base,{recursive:true,force:true});});
 const tenantId='tenant-a',payload=Buffer.from('verified customer test');
 const row=await admitAndStageSubmission({admission,root:intakeRoot,tenantId,entries:[{path:'test/example.test.js',type:'file',bytes:payload.length,sha256:createHash('sha256').update(payload).digest('hex')}],readChunks:async function*(){yield payload;}});
 const options={admission,tenantId,submissionId:row.id,intakeRoot,workspaceRoot,scratchRoot,guestPolicy:{kernelSha256:'a'.repeat(64),initrdSha256:'b'.repeat(64)},checkCapacity:async()=>true};
 return {options,row,payload};
}
test('provision exact verified source without intake metadata and resolve approved execution',async t=>{
 const {options,row,payload}=await fixture(t);
 const approved=await provisionSubmissionProject(options),project=join(options.workspaceRoot,row.stagedId);
 assert.deepEqual(await readdir(project),['test']);
 const target=join(project,'test/example.test.js');
 assert.deepEqual(await readFile(target),payload);
 assert.equal((await stat(target)).mode&0o777,0o400);
 assert.deepEqual(await readdir(options.scratchRoot),[]);
 const runId=randomUUID();
 assert.deepEqual(await resolveSubmissionExecution({...options,runId,resolveApprovedProfile:async()=>approved}),{runId,profileId:approved.profile.id,definitionSha256:nodeProfileDefinition(approved.profile),revisionSha256:row.revisionSha256});
 await assert.rejects(provisionSubmissionProject(options),/already exists/);
});
test('reject cross-tenant provisioning and modified source without publishing a worker project',async t=>{
 const {options,row,payload}=await fixture(t);
 await assert.rejects(provisionSubmissionProject({...options,tenantId:'tenant-b'}),/Verified submission required/);
 const path=join(options.intakeRoot,row.stagedId,'source/test/example.test.js');
 await chmod(path,0o600);await writeFile(path,Buffer.alloc(payload.length,120));
 await assert.rejects(provisionSubmissionProject(options),/integrity mismatch/);
 assert.deepEqual(await readdir(options.workspaceRoot),[]);
 assert.deepEqual(await readdir(options.scratchRoot),[]);
});
test('capacity refusal and cancellation fail closed',async t=>{
 const {options}=await fixture(t);let calls=0;
 await assert.rejects(provisionSubmissionProject({...options,checkCapacity:async()=>++calls<3}),/Provisioning capacity unavailable/);
 assert.deepEqual(await readdir(options.workspaceRoot),[]);
 assert.deepEqual(await readdir(options.scratchRoot),[]);
 const controller=new AbortController();controller.abort();
 await assert.rejects(provisionSubmissionProject({...options,signal:controller.signal}),{name:'AbortError'});
 assert.deepEqual(await readdir(options.workspaceRoot),[]);
});
