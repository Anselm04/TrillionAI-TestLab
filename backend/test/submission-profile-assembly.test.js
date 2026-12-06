import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {assembleSubmissionProfiles} from '../src/submission-profile-assembly.js';
import {nodeProfileDefinition} from '../src/node-execution-review.js';
function fixture(){
 const stagedId=randomUUID(),submissionId=randomUUID(),tenantId='tenant-a';
 const profile={id:'submission-'+stagedId,project:stagedId,revisionSha256:'a'.repeat(64),kernelSha256:'b'.repeat(64),initrdSha256:'c'.repeat(64)};
 const workerApproval={tenantId,submissionId,stagedId,profile},reviewerApproval=structuredClone(workerApproval);
 const workerGuest={kernel:'/worker/kernel',initrd:'/worker/initrd',kernelSha256:profile.kernelSha256,initrdSha256:profile.initrdSha256};
 const reviewerGuest={...workerGuest,kernel:'/review/kernel',initrd:'/review/initrd'};
 return {workerApproval,reviewerApproval,workerGuest,reviewerGuest};
}
test('assemble identical pinned definitions with separate local guest paths and allowlisted fields',()=>{
 const f=fixture();
 f.workerApproval.profile.runner='untrusted override';
 f.reviewerApproval.profile.workspaceRoot='/unexpected';
 const r=assembleSubmissionProfiles(f);
 assert.equal(nodeProfileDefinition(r.workerProfile),r.definitionSha256);
 assert.equal(nodeProfileDefinition(r.reviewerProfile),r.definitionSha256);
 assert.equal(r.workerProfile.kernel,f.workerGuest.kernel);
 assert.equal(r.reviewerProfile.kernel,f.reviewerGuest.kernel);
 assert.equal(r.approval.profile.kernel,undefined);
 assert.equal(r.workerProfile.runner,undefined);
 assert.equal(r.reviewerProfile.workspaceRoot,undefined);
});
test('reject mismatched tenant, submission, project and execution definitions',()=>{
 for(const mutate of [
 f=>{f.reviewerApproval.tenantId='other';},
 f=>{f.reviewerApproval.submissionId=randomUUID();},
 f=>{f.reviewerApproval.profile.project=randomUUID();},
 f=>{f.reviewerApproval.profile.revisionSha256='d'.repeat(64);},
 f=>{f.reviewerApproval.profile.testTimeoutMs=1000;}
 ]){
  const f=fixture();mutate(f);assert.throws(()=>assembleSubmissionProfiles(f),/binding mismatch|definitions differ/);
 }
});
test('reject unsafe guest paths and inconsistent image hashes',()=>{
 for(const kernel of ['relative','/worker/../kernel','/worker/a,b','/worker//kernel','/worker/a\n']){
  const f=fixture();f.workerGuest.kernel=kernel;assert.throws(()=>assembleSubmissionProfiles(f),/Protected guest paths/);
 }
 const f=fixture();f.reviewerGuest.initrdSha256='e'.repeat(64);
 assert.throws(()=>assembleSubmissionProfiles(f),/Guest policy mismatch/);
});
