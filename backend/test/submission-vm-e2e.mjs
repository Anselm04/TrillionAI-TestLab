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
import {createDurableNodeWorker} from '../src/node-worker-journal.js';
import {createNodeProfileRuntime} from '../src/node-profile-runtime.js';
import {executeVmNodeRun,guestFileDigest} from '../src/vm-node-runner.js';
import {reviewNodeReport} from '../src/node-execution-review.js';
import {DurableExecution} from '../src/durable-execution.js';
import {ApiResources} from '../src/api-resources.js';
import {createExecutionApi} from '../src/execution-api.js';
import {createReviewedNodeTraceVerifier, createTraceabilityPlan, evaluateTraceability} from '../src/requirement-traceability.js';
import {assessWholeSystemReviewedRuntime, runWholeSystemAssurance} from '../src/whole-system-assurance.js';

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
 for(const [verdict,expected] of [['pass','PASSED'],['fail','FAILED'],['mixed-pass','PASSED'],['mixed-fail','FAILED']]){
  const mixed=verdict.startsWith('mixed-');
  const payloads=new Map(mixed ? [
   ['fixture.test.mjs',Buffer.from(`import test from 'node:test'; import assert from 'node:assert/strict';
    import {value} from './lib/entry.mts';
    test('mixed module boundary',()=>assert.equal(value(2), 3));`)],
   ['lib/entry.mts',Buffer.from(`import {increment} from './value.mjs';
    export function value(input: number): number {return increment(input);}`)],
   ['lib/value.mjs',Buffer.from(`export function increment(input) {return input + ${expected==='PASSED'?1:2};}`)],
  ] : [
   ['fixture.test.js',Buffer.from(`const test=require('node:test'),assert=require('node:assert/strict');
    test('customer fixture',()=>assert.equal(1,${expected==='PASSED'?1:2}));`)],
  ]);
  const entries=Array.from(payloads,([path,payload])=>({
   path,type:'file',bytes:payload.length,sha256:createHash('sha256').update(payload).digest('hex')
  }));
  const tenantId='tenant-'+verdict;
  const row=await admitAndStageSubmission({admission,root:dirs.intake,tenantId,entries,readChunks:async function*(path){yield payloads.get(path);}});
  const options={admission,tenantId,submissionId:row.id,intakeRoot:dirs.intake,scratchRoot:dirs.scratch,guestPolicy:guest,checkCapacity};
  const workerApproval=await provisionSubmissionProject({...options,workspaceRoot:dirs.worker});
  const reviewerApproval=await provisionSubmissionProject({...options,workspaceRoot:dirs.reviewer});
  const assembled=assembleSubmissionProfiles({workerApproval,reviewerApproval,workerGuest:guest,reviewerGuest:guest});
  const executeWorker=createNodeWorkerExecution({requireExecutionContext:true,profiles:[assembled.workerProfile],workerPrivateKey:worker.privateKey,execute:(profile,signal)=>executeVmNodeRun({...profile,workspaceRoot:dirs.worker,snapshotRoot:dirs.wsnap,reportRoot:dirs.wreport,checkCapacity,signal})});
  let workerRuns=0, loseReply=false;
  const durableWorker=createDurableNodeWorker({database:join(root,verdict+'-worker.sqlite'),execute:async(...args)=>{
   workerRuns++;
   return executeWorker(...args);
  }});
  const dispatchWorker=async(expected,signal)=>{
   const result=await durableWorker.execute(expected,signal);
   if(loseReply)throw Error('Fixture disconnects after the worker commits');
   return result;
  };
  dispatchWorker.lookup=expected=>durableWorker.lookup(expected);
  const review=(request,signal)=>reviewNodeReport({...request,requireExecutionContext:true,profile:assembled.reviewerProfile,workerPublicKey:worker.publicKey,reviewerPrivateKey:reviewer.privateKey,signal,rerun:(_,s)=>executeVmNodeRun({...assembled.reviewerProfile,executionContext:request.expected,workspaceRoot:dirs.reviewer,snapshotRoot:dirs.rsnap,reportRoot:dirs.rreport,checkCapacity,signal:s})});
  const testId='mixed-module-boundary';
  const controllerProfile=mixed?{...assembled.controllerProfile,traceTestId:testId}:assembled.controllerProfile;
  const runtime=await createNodeProfileRuntime({requireExecutionContext:true,profiles:[controllerProfile],workspaceRoot:dirs.controller,snapshotRoot:dirs.csnap,reportRoot:dirs.creport,bundleRoot:dirs.bundle,workerPublicKey:worker.publicKey,reviewerPublicKey:reviewer.publicKey,dispatchWorker,review,checkCapacity});
  const runId=randomUUID(),resolveApprovedProfile=async()=>assembled.approval;
  await assert.rejects(resolveSubmissionExecution({admission,tenantId:'other',submissionId:row.id,runId,resolveApprovedProfile}),/Verified submission required/);
  const context=await resolveSubmissionExecution({admission,tenantId,submissionId:row.id,runId,resolveApprovedProfile});
  const journal=new DurableExecution(join(root,verdict+'-journal.sqlite'),{profiles:runtime.profiles});
  const resources=new ApiResources(join(root,verdict+'-resources.sqlite'));
  let api,observed,bundle;
  try{
   api=createExecutionApi({journal,runtime,resources,profiles:[assembled.controllerProfile],checkCapacity,schedule:()=>{}});
   const principal={tenantId,projects:[row.stagedId],permissions:['runs:read','runs:submit']};
   const outsider={...principal,tenantId:'other',projects:null};
   await assert.rejects(api.submit(outsider,row.stagedId),/ACCESS_DENIED/);
   const job=await api.submit(principal,row.stagedId);
   assert.equal(job.profileId,context.profileId);
   assert.equal(job.definitionSha256,context.definitionSha256);
   assert.equal(job.revisionSha256,context.revisionSha256);
   assert.equal(await api.get(outsider,job.runId),null);
   assert.equal(api.cancel(outsider,job.runId),null);
   await api.pump();
   const completed=await api.get(principal,job.runId);
   assert.equal(completed.state,'VERIFIED');
   for(const report of [completed.report,completed.independent]){
    assert.deepEqual(report.executionContext,Object.fromEntries(['runId','profileId','definitionSha256','revisionSha256'].map(k=>[k,completed[k]])));
    assert.match(report.execution.contextNonce,/^[0-9a-f]{64}$/);
   }
   assert.notEqual(completed.report.execution.contextNonce,completed.independent.execution.contextNonce);
   assert.deepEqual(completed.report.languageInventory,completed.independent.languageInventory);
   assert.equal(completed.report.languageInventory.revisionSha256,row.revisionSha256);
   assert.deepEqual(completed.report.languageInventory.languages,mixed
     ? [{id:'javascript',files:2},{id:'typescript',files:1}]
     : [{id:'javascript',files:1}]);
   assert.equal(resources.executionJob(job.runId).state,'COMPLETE');
   observed=completed.result.observation;
   assert.equal(observed.status,expected);
   assert.equal(await runtime.verifyStored(observed,completed),true);
   bundle=await runtime.readBundle(job.runId);
   if(mixed){
    const environmentId='qemu-node-v1';
    const componentId='mixed-node-fixture';
    const binding={testId,componentId,environmentId,profileId:job.profileId,revisionSha256:job.revisionSha256,definitionSha256:job.definitionSha256};
    const plan=createTraceabilityPlan({revisionSha256:job.revisionSha256,
     requirements:[{id:'LANG-49',title:'Mixed JavaScript and TypeScript module interface'}],
     tests:[{id:testId,environmentId,definitionSha256:job.definitionSha256,requirementIds:['LANG-49']}],
    });
    const traceObservation={...binding,evidenceId:observed.evidenceId,status:observed.status,evidence:observed};
    const verifyObservation=createReviewedNodeTraceVerifier({bindings:[binding],runtime});
    const trace=await evaluateTraceability({plan,observations:[traceObservation],verifyObservation});
    assert.equal(trace.requirements[0].status,expected);
    const forged={...traceObservation,evidence:{...observed,reportSha256:'0'.repeat(64)}};
    const rejected=await evaluateTraceability({plan,observations:[forged],verifyObservation});
    assert.equal(rejected.requirements[0].status,'UNVERIFIED');
    const system={
     catalogSemanticAnalysis:'NOT_IMPLEMENTED',
     components:[{id:componentId,language:'javascript-typescript',status:'RUNTIME_RECEIPT_RECORDED',
      runStatus:'NOT_EXECUTED',semanticAnalysis:'NOT_IMPLEMENTED',proof:'NOT_A_PROOF',wholeSystem:'NOT_ASSURED',
      revisionSha256:job.revisionSha256,evidenceSha256:observed.reportSha256}],
     propertyManifest:{revisionSha256:job.revisionSha256,
      properties:[{id:'LANG-49',componentIds:[componentId],assumptions:['Submitted modules and the pinned guest']}]},
     runtimeObservations:[traceObservation],
    };
    const whole=await assessWholeSystemReviewedRuntime(system,{plan,bindings:[binding],runtime});
    assert.equal(whole.wholeSystem,'NOT_ASSURED');
    assert.equal(whole.propertyTrace.properties[0].status,'NOT_ASSURED');
    assert.equal(whole.propertyTrace.properties[0].reviewedRuntime.status,expected);
    const mismatched={...system,components:[{...system.components[0],evidenceSha256:'0'.repeat(64)}]};
    const unlinked=await assessWholeSystemReviewedRuntime(mismatched,{plan,bindings:[binding],runtime});
    assert.equal(unlinked.propertyTrace.properties[0].reviewedRuntime.status,'UNVERIFIED');
    const assurancePath=join(root,verdict+'-assurance.sqlite');
    const reopen=()=>new DurableExecution(assurancePath,{profiles:runtime.profiles});
    let assuranceJournal=reopen();
    try{
     const execute=()=>runWholeSystemAssurance(system,{plan,bindings:[binding],journal:assuranceJournal,
      cycleId:'reviewed-mixed-fixture',checkCapacity,nodeRuntime:runtime});
     loseReply=true;
     const interrupted=await execute();
     assert.equal(interrupted.execution.attempts,1);
     assert.equal(interrupted.propertyTrace.properties[0].evidenceStatus,'UNRESOLVED');
     const [blocked]=assuranceJournal.historyPage().entries;
     assert.equal(blocked.state,'BLOCKED');
     assuranceJournal.close();
     assuranceJournal=reopen();
     loseReply=false;
     const integrated=await execute();
     assert.equal(integrated.execution.attempts,0);
     const [check]=integrated.propertyTrace.properties[0].reviewedRuntime.tests;
     assert.equal(check.status,expected);
     assert.equal(check.evidence.runId,blocked.runId);
     assert.equal(workerRuns,2);
     const journalRun=assuranceJournal.get(check.evidence.runId);
     assert.equal(await runtime.verifyStored(journalRun.result.observation,journalRun),true);
     const wrongTest={...journalRun.result.observation,testId:'unregistered-test'};
     assert.equal(await runtime.verifyStored(wrongTest,journalRun),false);
    }finally{assuranceJournal.close();}
    for(const receipt of [bundle.report,bundle.independent]){
     const output=Buffer.from(receipt.evidence.stdoutBase64,'base64').toString('utf8');
     const outcome=expected==='PASSED'?'ok':'not ok';
     assert.match(output,new RegExp(`^${outcome} 1 - mixed module boundary$`,'m'));
    }
   }
  }finally{await api?.stop();journal.close();resources.close();durableWorker.close();}
  assert.notEqual(bundle.report.id,bundle.independent.id);
  assert.equal(bundle.review.body.decision,'EVIDENCE_ACCEPTED');
  assert.equal(bundle.review.body.productionReady,false);
  assert.deepEqual(await readdir(dirs.wsnap),[]);
  assert.deepEqual(await readdir(dirs.rsnap),[]);
  console.log(JSON.stringify({tenantId,status:observed.status,independentlyVerified:true,scope:'SUBMISSION_VM_FIXTURE',productionReady:false}));
 }
}finally{admission?.close();await rm(root,{recursive:true,force:true});}
