import assert from 'node:assert/strict';
import {mkdtemp,mkdir,readdir,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createHash,generateKeyPairSync,randomUUID} from 'node:crypto';
import {SubmissionAdmission} from '../src/submission-admission.js';
import {admitAndStageSubmission} from '../src/submission-intake.js';
import {provisionSubmissionProject} from '../src/submission-worker-provision.js';
import {assembleSubmissionProfiles} from '../src/submission-profile-assembly.js';
import {resolveSubmissionExecution} from '../src/submission-execution-gate.js';
import {createNodeWorkerExecution} from '../src/node-worker-execution.js';
import {createNodeProfileRuntime} from '../src/node-profile-runtime.js';
import {executeVmNodeRun,guestFileDigest} from '../src/vm-node-runner.js';
import {reviewNodeReport} from '../src/node-execution-review.js';

const root=await mkdtemp(join(tmpdir(),'submission-vm-e2e-'));
let admission;
try{
 const dirs={};
 for(const name of ['intake','worker','reviewer','scratch','wsnap','rsnap','wreport','rreport','csnap','creport','bundle','controller']){
  dirs[name]=join(root,name);await mkdir(dirs[name],{mode:0o700});
 }
 const kernel=process.env.TESTLAB_VM_KERNEL,initrd=process.env.TESTLAB_VM_INITRD;
 const guest={kernel,initrd,kernelSha256:await guestFileDigest(kernel,{maxBytes:32*1024*1024}),initrdSha256:await guestFileDigest(initrd)};
 const worker=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519');
 admission=new SubmissionAdmission(join(root,'admission.sqlite'));
 const checkCapacity=async()=>true;
 for(const [verdict,expected] of [['pass','PASSED'],['fail','FAILED']]){
  const payload=Buffer.from("const test=require('node:test'),assert=require('node:assert/strict');test('customer fixture',()=>{assert.equal(1,"+(verdict==='pass'?'1':'2')+");});");
  const entries=[{path:'fixture.test.js',type:'file',bytes:payload.length,sha256:createHash('sha256').update(payload).digest('hex')}];
  const tenantId='tenant-'+verdict;
  const row=await admitAndStageSubmission({admission,root:dirs.intake,tenantId,entries,readChunks:async function*(){yield payload;}});
  const options={admission,tenantId,submissionId:row.id,intakeRoot:dirs.intake,scratchRoot:dirs.scratch,guestPolicy:guest,checkCapacity};
  const workerApproval=await provisionSubmissionProject({...options,workspaceRoot:dirs.worker});
  const reviewerApproval=await provisionSubmissionProject({...options,workspaceRoot:dirs.reviewer});
  const assembled=assembleSubmissionProfiles({workerApproval,reviewerApproval,workerGuest:guest,reviewerGuest:guest});
  const dispatchWorker=createNodeWorkerExecution({profiles:[assembled.workerProfile],workerPrivateKey:worker.privateKey,execute:(profile,signal)=>executeVmNodeRun({...profile,workspaceRoot:dirs.worker,snapshotRoot:dirs.wsnap,reportRoot:dirs.wreport,checkCapacity,signal})});
  const review=(request,signal)=>reviewNodeReport({...request,profile:assembled.reviewerProfile,workerPublicKey:worker.publicKey,reviewerPrivateKey:reviewer.privateKey,signal,rerun:(_,s)=>executeVmNodeRun({...assembled.reviewerProfile,workspaceRoot:dirs.reviewer,snapshotRoot:dirs.rsnap,reportRoot:dirs.rreport,checkCapacity,signal:s})});
  const runtime=await createNodeProfileRuntime({profiles:[assembled.approval.profile],workspaceRoot:dirs.controller,snapshotRoot:dirs.csnap,reportRoot:dirs.creport,bundleRoot:dirs.bundle,workerPublicKey:worker.publicKey,reviewerPublicKey:reviewer.publicKey,dispatchWorker,review,checkCapacity});
  const runId=randomUUID(),resolveApprovedProfile=async()=>assembled.approval;
  await assert.rejects(resolveSubmissionExecution({admission,tenantId:'other',submissionId:row.id,runId,resolveApprovedProfile}),/Verified submission required/);
  const context=await resolveSubmissionExecution({admission,tenantId,submissionId:row.id,runId,resolveApprovedProfile});
  const registered=runtime.profiles.find(p=>p.id===context.profileId);
  assert.ok(registered);
  const observed=await registered.execute(context);
  assert.equal(observed.status,expected);
  assert.equal(await registered.verify(observed,context),true);
  assert.equal(await runtime.verifyStored(observed,context),true);
  const bundle=await runtime.readBundle(runId);
  assert.notEqual(bundle.report.id,bundle.independent.id);
  assert.equal(bundle.review.body.decision,'EVIDENCE_ACCEPTED');
  assert.equal(bundle.review.body.productionReady,false);
  assert.deepEqual(await readdir(dirs.wsnap),[]);
  assert.deepEqual(await readdir(dirs.rsnap),[]);
  console.log(JSON.stringify({tenantId,status:observed.status,independentlyVerified:true,scope:'SUBMISSION_VM_FIXTURE',productionReady:false}));
 }
}finally{admission?.close();await rm(root,{recursive:true,force:true});}
