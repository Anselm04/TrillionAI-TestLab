import assert from 'node:assert/strict';
import {createHash, generateKeyPairSync, randomUUID} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {mkdir, mkdtemp, rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {reviewedTap, guestEvidence} from './fixtures/reviewed-tap.js';
import {makeObservation, sealReport} from '../src/evidence.js';
import {nodeProfileDefinition, attestNodeReport, reviewNodeReport} from '../src/node-execution-review.js';
import {createDurableNodeWorker} from '../src/node-worker-journal.js';
import {NodeReviewJournal} from '../src/node-review-journal.js';
import {createNodeProfileRuntime} from '../src/node-profile-runtime.js';
import {DurableExecution} from '../src/durable-execution.js';
import {ApiResources} from '../src/api-resources.js';
import {createExecutionApi} from '../src/execution-api.js';
import {maximumGuestMilliseconds} from '../src/execution-credits.js';
import {cancelledDispatchModel} from '../src/formal-cancelled-dispatch.js';
import {checkReachability, normalizeFormalModel} from '../src/formal-model.js';
import {checkFormalTransitionWitnesses} from '../src/formal-transition-witnesses.js';
import {createRegisteredFormalVerifier} from '../src/registered-formal-verifier.js';
import {createFormalEvidenceWorker, createFormalEvidenceReviewer} from '../src/formal-evidence.js';
import {openSourceLinkedModels} from '../src/source-linked-formal-model.js';
import {TLC_SHA256} from '../src/tlc-formal-verification.js';

const digest = value => createHash('sha256').update(value).digest('hex');
const files = ['api-resources.js','execution-credits.js','execution-api.js','durable-execution.js','node-worker-journal.js',
  'node-review-journal.js','node-profile-runtime.js','node-execution-review.js','node-review-recovery.js','evidence.js'];
const revisionSha256 = digest(JSON.stringify(files.map(path =>
  [path,digest(readFileSync(new URL('../src/'+path,import.meta.url)))])));
const definitionSha256 = digest(JSON.stringify([
  digest(readFileSync(new URL(import.meta.url))),
  digest(readFileSync(new URL('../src/formal-cancelled-dispatch.js',import.meta.url))),
  digest(readFileSync(new URL('./fixtures/reviewed-tap.js',import.meta.url))),
]));
const tenant='cancelled-dispatch-a',foreignTenant='cancelled-dispatch-b';
const profile={id:'node-suite',project:'fixture',revisionSha256,kernelSha256:'b'.repeat(64),initrdSha256:'c'.repeat(64)};
const principal={tenantId:tenant,userId:'fixture-user',aal2:true,projects:[profile.project],permissions:['runs:submit','runs:read']};
const foreign={...principal,tenantId:foreignTenant,userId:'other-user'};
const charge=240,units=maximumGuestMilliseconds+charge;
const model=mutation=>cancelledDispatchModel(revisionSha256,mutation);
const mutations=['releaseRunning','publishLatePass','settleWithoutReview'];

function report(metered=false){
 const observation=makeObservation({checkId:'node-built-in-tests',command:'node --test --test-reporter=tap',
  runnerResult:reviewedTap('PASSED'),environment:{engine:'qemu-node-v1',kernelSha256:profile.kernelSha256,
   initrdSha256:profile.initrdSha256,acceleration:'tcg',network:'none',sourceReadOnly:true,childUid:1000,
   memoryMiB:1024,cpus:1,nodeVersion:'v22.23.5'}});
 return sealReport({id:randomUUID(),project:profile.project,sourceRevision:{sha:revisionSha256},status:'PASSED',
  observations:[observation],evidence:guestEvidence(observation,profile),execution:{engine:'qemu-node-v1',
   kernelSha256:profile.kernelSha256,initrdSha256:profile.initrdSha256,cleanupVerified:true,network:'disabled',
   readOnly:true,resourceLimits:true,...(metered?{guestMilliseconds:charge}:{})},
  snapshotCleanupVerified:true,productionReady:false});
}

async function observeTransition(root,trace,action){
 await mkdir(root,{mode:0o700});
 const workspaceRoot=join(root,'workspace');await mkdir(workspaceRoot,{mode:0o700});
 const workerKeys=generateKeyPairSync('ed25519'),reviewerKeys=generateKeyPairSync('ed25519');
 let resources,journal,api,runtime,worker,reviewer,jobId,pending,release,committed;
 let workerRuns=0,reviewRuns=0,returned=false,lookupMode='missing';
 let observedWorkerSignal;
 const now=Date.now();
 async function open(){
  resources=new ApiResources(join(root,'resources.sqlite'));
  resources.configureExecutionCredits(true);
  worker=createDurableNodeWorker({database:join(root,'worker.sqlite'),execute:async expected=>{
   workerRuns++;
   const complete=report(true);
   return {report:complete,attestation:attestNodeReport({report:complete,expected,profile,workerPrivateKey:workerKeys.privateKey})};
  }});
  reviewer=new NodeReviewJournal(join(root,'reviewer.sqlite'));
  const dispatch=async(expected,signal)=>{
   observedWorkerSignal=signal;
   const receipt=await worker.execute(expected);
   await new Promise(resolve=>{release=resolve;committed();});
   returned=true;
   return receipt;
  };
  dispatch.lookup=async expected=>{
   if(lookupMode==='missing')return null;
   const recorded=worker.lookup(expected);
   if(lookupMode==='good')return recorded;
   const changed=structuredClone(recorded);
   if(changed.status==='RECORDED')changed.result.attestation.signature='x'.repeat(88);
   return changed;
  };
  runtime=await createNodeProfileRuntime({profiles:[profile],workspaceRoot,snapshotRoot:join(root,'snapshots'),
   reportRoot:join(root,'reports'),bundleRoot:join(root,'bundles'),workerPublicKey:workerKeys.publicKey,
   reviewerPublicKey:reviewerKeys.publicKey,dispatchWorker:dispatch,checkCapacity:async()=>true,
   review:async request=>reviewer.review(request,async body=>reviewNodeReport({report:body.report,
    attestation:body.attestation,expected:body.expected,profile,workerPublicKey:workerKeys.publicKey,
    reviewerPrivateKey:reviewerKeys.privateKey,rerun:async()=>{reviewRuns++;return report();}}))});
  journal=new DurableExecution(join(root,'execution.sqlite'),{profiles:runtime.profiles});
  api=createExecutionApi({journal,runtime,resources,profiles:[profile],creditMode:true,
   mayDispatch:async()=>true,checkCapacity:async()=>true,schedule:()=>{}});
 }
 async function close(){
  // Never close an active controller. Finish the deterministic transport
  // barrier if a witness ends in the running or cancel-in-flight state.
  release?.();
  if(pending){await pending;pending=null;}
  if(api){await api.stop();api=null;}
  if(journal){journal.close();journal=null;}
  if(resources){resources.close();resources=null;}
  if(worker){worker.close();worker=null;}
  if(reviewer){reviewer.close();reviewer=null;}
 }
 async function reopenWhenQuiescent(){
  if(pending)return;
  await close();await open();
 }
 async function state(){
  const job=journal.get(jobId),usage=resources.executionCreditUsage(tenant),other=resources.executionCreditUsage(foreignTenant);
  assert.ok(job?.integrity);
  const started=workerRuns>0;
  assert.ok(workerRuns<=1);
  const cancelled=['CANCELLED_BEFORE_EXECUTION','CANCEL_REQUESTED'].includes(job.result?.reason)||
   job.result?.recovery?.reason==='CANCEL_REQUESTED';
  const settled=usage.latestExecutions[0].state==='SETTLED',released=usage.latestExecutions[0].state==='RELEASED';
  assert.equal(usage.latestExecutions.length,1);
  assert.equal(usage.held,settled||released?0:maximumGuestMilliseconds);
  assert.equal(usage.spent,settled?charge:0);
  assert.equal(usage.balance,units-(settled?charge:0));
  assert.equal(other.balance,units);assert.equal(other.held,0);assert.equal(other.spent,0);
  assert.equal(resources.owns('execution',jobId,tenant),true);
  assert.equal(resources.owns('execution',jobId,foreignTenant),false);
  const expected={runId:jobId,profileId:profile.id,definitionSha256:nodeProfileDefinition(profile),revisionSha256};
  const receipt=worker.lookup(expected);
  assert.equal(receipt?.status==='RECORDED',started);
  let reviewed=false;
  if(job.result?.observation||job.result?.settlementReceipt){
   const observation=job.result.observation??job.result.settlementReceipt;
   reviewed=await runtime.verifyStored(observation,expected);
   assert.equal(reviewed,true,'Retained result must have both signed evidences');
  }
  assert.equal(reviewRuns,Number(reviewed));
  const visible=await api.get(principal,jobId);
  const visiblePass=visible?.result?.observation?.status==='PASSED'||visible?.report?.status==='PASSED';
  if(cancelled&&settled){
   assert.equal(visible.state,'BLOCKED');
   assert.deepEqual(visible.result,{reason:'CANCELLED_RECEIPT_RECONCILED'});
   assert.doesNotMatch(JSON.stringify(visible),/PASSED/);
   assert.equal(job.result.observation,undefined);
   assert.equal(job.result.settlementReceipt.status,'PASSED');
  }
  if(cancelled&&started&&!settled){
   assert.equal(job.state,'BLOCKED');
   assert.equal(job.result.terminationVerified,false);
   assert.equal(resources.hasUnconfirmedExecution(),true);
  }
  return {started,cancelled,returned,reviewed,settled,released,visiblePass};
 }
 async function apply(id){
  const before=await state();
  switch(id){
   case 'start': {
    if(before.started||before.cancelled)return false;
    const ready=new Promise(resolve=>{committed=resolve;});
    pending=api.pump();
    // A fault that never reaches the worker must fail the witness rather
    // than leave an unresolved barrier.
    await Promise.race([ready,pending.then(()=>assert.fail('Dispatch returned before durable worker commit'))]);
    assert.equal(journal.get(jobId).state,'RUNNING');
    return true;
   }
   case 'cancel': {
    const result=api.cancel(principal,jobId);
    if(before.cancelled||before.settled){assert.equal(result.status,'ALREADY_TERMINAL');return false;}
    assert.equal(result.status,before.started?'CANCEL_REQUESTED':'CANCELLED_BEFORE_EXECUTION');
    if(before.started)assert.equal(observedWorkerSignal.aborted,true);
    return true;
   }
   case 'returnReceipt':
    if(!before.started||before.returned)return false;
    release();await pending;pending=null;release=null;
    return true;
   case 'badRecovery':
    if(before.started&&before.cancelled&&before.returned&&!before.settled){
     lookupMode='bad';await api.pump();
     assert.equal(reviewRuns,0);
     assert.equal(resources.hasUnconfirmedExecution(),true);
    }
    return false;
   case 'goodRecovery':
    if(!(before.started&&before.cancelled&&before.returned&&!before.settled)){
     if(before.settled)await api.pump(); // exact repeat never charges again
     return false;
    }
    lookupMode='good';await api.pump();await api.pump();
    assert.equal(resources.hasUnconfirmedExecution(),false);
    return true;
   case 'foreignCancel':
    assert.equal(api.cancel(foreign,jobId),null);
    assert.equal(await api.get(foreign,jobId),null);
    return false;
   default:throw Error('Unexpected cancellation witness action');
  }
 }
 try {
  await open();
  for(const account of [tenant,foreignTenant]){
   resources.applyExecutionCreditEvent({id:account+'-entitlement',tenant:account,kind:'ENTITLEMENT',
    generation:1,expires:now+900000,spendLimit:units,simultaneous:1});
   resources.applyExecutionCreditEvent({id:account+'-credits',tenant:account,kind:'CREDIT',units});
  }
  jobId=(await api.submit(principal,profile.project,'cancel-receipt')).runId;
  await reopenWhenQuiescent();
  assert.deepEqual(await state(),trace[0].state);
  for(const step of trace.slice(1)){
   assert.equal(await apply(step.action),true,step.action);
   await reopenWhenQuiescent();
   assert.deepEqual(await state(),step.state);
  }
  const before=await state(),enabled=await apply(action);
  await reopenWhenQuiescent();
  return {before,enabled,state:await state()};
 }finally{await close();}
}
function projection(root){
 let count=0;
 return {id:'cancelled-dispatch-signed-receipt-sqlite',definitionSha256,maxTransitions:64,
  async observe({revisionSha256:revision,trace,action}){
   assert.equal(revision,revisionSha256);
   return observeTransition(join(root,'witness-'+count++),trace,action);
  }};
}
test('finite cancellation model matches metered controller and signed late receipt reconciliation without a visible late pass',async t=>{
 const root=await mkdtemp(join(tmpdir(),'testlab-cancelled-witness-'));
 t.after(()=>rm(root,{recursive:true,force:true}));
 const declared=normalizeFormalModel(model()),witness=projection(root);
 const actual=await checkFormalTransitionWitnesses(declared,witness);
 assert.equal(actual.checked?.status,'FIXED_POINT',JSON.stringify(actual));
 assert.equal(actual.implementation.transitionsChecked,actual.checked.states*declared.actions.length);
 assert.equal(actual.implementation.transitionsChecked,42);
 for(const mutation of mutations){
  const faulty=normalizeFormalModel(model(mutation));
  assert.equal(checkReachability(faulty).status,'COUNTEREXAMPLE');
  assert.equal((await checkFormalTransitionWitnesses(faulty,witness)).reason,'IMPLEMENTATION_TRANSITION_MISMATCH');
 }
});
for(const config of [
 {kind:'z3',library:process.env.TESTLAB_Z3_LIBRARY,librarySha256:process.env.TESTLAB_Z3_SHA256,version:process.env.TESTLAB_Z3_VERSION},
 {kind:'tlc',library:process.env.TESTLAB_TLC_LIBRARY,java:process.env.TESTLAB_TLC_JAVA,librarySha256:TLC_SHA256,version:'1.7.4'},
]){
 test(`${config.kind} agrees with cancellation projection and refutes all three faults`,{skip:!config.library},async t=>{
  const root=await mkdtemp(join(tmpdir(),'testlab-cancelled-solver-'));
  t.after(()=>rm(root,{recursive:true,force:true}));
  const actual=await createRegisteredFormalVerifier(config,projection(root)).evaluate(model());
  assert.equal(actual.status,'PROVEN_WITHIN_STATED_ASSUMPTIONS',JSON.stringify(actual));
  assert.equal(actual.implementation.transitionsChecked,42);
  for(const mutation of mutations){
   const faulty=await createRegisteredFormalVerifier(config).evaluate(model(mutation));
   assert.equal(faulty.status,'DISPROVEN_WITH_COUNTEREXAMPLE',JSON.stringify(faulty));
  }
 });
}
test('real Z3 cancellation witness binds independently signed replay to exact source',{skip:!process.env.TESTLAB_Z3_LIBRARY},async t=>{
 const root=await mkdtemp(join(tmpdir(),'testlab-cancelled-linked-'));
 t.after(()=>rm(root,{recursive:true,force:true}));
 const workerRoot=join(root,'worker'),reviewerRoot=join(root,'reviewer');await Promise.all([mkdir(workerRoot),mkdir(reviewerRoot)]);
 const config={kind:'z3',library:process.env.TESTLAB_Z3_LIBRARY,librarySha256:process.env.TESTLAB_Z3_SHA256,version:process.env.TESTLAB_Z3_VERSION};
 const scope={runId:'cancelled-dispatch-link',tenantId:tenant,solverSha256:config.librarySha256};
 const source={kind:'hcie',tenantId:tenant,recordId:'cancelled-dispatch-implementation',revisionSha256};
 const a=generateKeyPairSync('ed25519'),b=generateKeyPairSync('ed25519');
 const worker=createFormalEvidenceWorker({database:join(root,'worker.sqlite'),verifier:createRegisteredFormalVerifier(config,projection(workerRoot)),privateKey:a.privateKey});
 const reviewer=createFormalEvidenceReviewer({database:join(root,'reviewer.sqlite'),verifier:createRegisteredFormalVerifier(config,projection(reviewerRoot)),workerPublicKey:a.publicKey,privateKey:b.privateKey});
 const links=openSourceLinkedModels(join(root,'links.sqlite'));
 try{
  const observation=await worker.produce({model:model(),scope});
  const bundle=await reviewer.review({model:model(),scope,observation});
  assert.equal(observation.report.implementation.transitionsChecked,42);
  const trust={scope,bundle,workerPublicKey:a.publicKey,reviewerPublicKey:b.publicKey};
  links.link(model(),source);
  const checked=links.assessVerified(model(),source,trust);
  assert.equal(checked.evidenceCurrent,true);assert.equal(checked.evidenceReview,'INDEPENDENTLY_REPRODUCED');
  assert.equal(checked.formalStatus,'PROVEN_WITHIN_STATED_ASSUMPTIONS');assert.equal(checked.sourceProved,false);
  assert.equal(links.assessVerified(model(),{...source,revisionSha256:digest('changed-cancellation-source')},trust).status,'INVALIDATED');
  assert.equal(links.assessVerified(model(),source,trust).evidenceCurrent,false);
 }finally{links.close();worker.close();reviewer.close();}
});
