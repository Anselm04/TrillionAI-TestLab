import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {resolveSubmissionExecution} from '../src/submission-execution-gate.js';
import {nodeProfileDefinition} from '../src/node-execution-review.js';
function fixture(){
 const tenantId='tenant-a',submissionId=randomUUID(),runId=randomUUID(),stagedId=randomUUID(),revisionSha256='a'.repeat(64);
 const row={tenantId,state:'STAGED',stagedId,revisionSha256};
 const profile={id:'approved-profile',project:stagedId,revisionSha256,kernelSha256:'b'.repeat(64),initrdSha256:'c'.repeat(64)};
 const approved={tenantId,submissionId,stagedId,profile};
 const options={tenantId,submissionId,runId,admission:{get:(tenant,id)=>tenant===tenantId&&id===submissionId?{...row}:null},resolveApprovedProfile:async()=>approved};
 return {options,row,profile,approved};
}
test('only verified tenant submission resolves to exact approved worker context',async()=>{
 const {options,profile}=fixture();
 assert.deepEqual(await resolveSubmissionExecution(options),{runId:options.runId,profileId:profile.id,definitionSha256:nodeProfileDefinition(profile),revisionSha256:profile.revisionSha256});
 await assert.rejects(resolveSubmissionExecution({...options,tenantId:'tenant-b'}),/Verified submission required/);
});
test('reject reserved and uncertain submissions before registry access',async()=>{
 const {options,row}=fixture();
 for(const state of ['RESERVED','UNCERTAIN']){
  row.state=state;
  await assert.rejects(resolveSubmissionExecution({...options,resolveApprovedProfile:async()=>assert.fail('registry must not be called')}),/Verified submission required/);
 }
});
test('reject mismatched approval, revision and stale admission',async()=>{
 const {options,row,approved}=fixture();
 for(const override of [{tenantId:'other'},{submissionId:randomUUID()},{stagedId:randomUUID()},{profile:{...approved.profile,project:randomUUID()}},{profile:{...approved.profile,revisionSha256:'d'.repeat(64)}}]){
  await assert.rejects(resolveSubmissionExecution({...options,resolveApprovedProfile:async()=>({...approved,...override})}),/Approved submission worker profile required/);
 }
 await assert.rejects(resolveSubmissionExecution({...options,resolveApprovedProfile:async()=>{row.state='UNCERTAIN';return approved;}}),/Submission changed before execution/);
});
test('cancelled execution never receives a worker context',async()=>{
 const {options,approved}=fixture(),controller=new AbortController();
 await assert.rejects(resolveSubmissionExecution({...options,signal:controller.signal,resolveApprovedProfile:async()=>{controller.abort();return approved;}}),{name:'AbortError'});
});
