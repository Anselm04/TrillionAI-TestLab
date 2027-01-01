import {reviewedTap,guestEvidence} from './fixtures/reviewed-tap.js';
import {test} from 'node:test';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import assert from 'node:assert/strict';
import {generateKeyPairSync,randomBytes,randomUUID} from 'node:crypto';
import {mkdtemp,rm,readFile,writeFile,mkdir} from 'node:fs/promises';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {makeObservation,sealReport,readNodeTapSummary} from '../src/evidence.js';
import {nodeProfileDefinition,attestNodeReport,verifyNodeAttestation,reviewNodeReport,verifyNodeReview} from '../src/node-execution-review.js';
import {nodeBootChallenge} from '../src/node-report-context.js';
import {NodeReviewJournal} from '../src/node-review-journal.js';
import {createNodeProfileRuntime} from '../src/node-profile-runtime.js';
import {DurableExecution} from '../src/durable-execution.js';
import {ApiResources} from '../src/api-resources.js';
import {createExecutionApi} from '../src/execution-api.js';
import {createDurableNodeWorker} from '../src/node-worker-journal.js';
import {createNodeWorkerClient,createNodeWorkerService} from '../src/node-worker-transport.js';
import {createProtectedBackup,restoreProtectedBackup} from '../src/protected-backup.js';
import {createTraceabilityPlan} from '../src/requirement-traceability.js';
import {runWholeSystemAssurance} from '../src/whole-system-assurance.js';
const worker=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519');
const profile={id:'node-suite',project:'fixture',revisionSha256:'a'.repeat(64),kernelSha256:'b'.repeat(64),initrdSha256:'c'.repeat(64)};
const context=()=>({runId:randomUUID(),profileId:profile.id,definitionSha256:nodeProfileDefinition(profile),revisionSha256:profile.revisionSha256});
function report(status='PASSED',name){
 const observation=makeObservation({checkId:'node-built-in-tests',command:'node --test --test-reporter=tap',runnerResult:reviewedTap(status,name),environment:{engine:'qemu-node-v1',kernelSha256:profile.kernelSha256,initrdSha256:profile.initrdSha256,acceleration:'tcg',network:'none',sourceReadOnly:true,childUid:1000,memoryMiB:1024,cpus:1,nodeVersion:'v22.23.5'}});
 return sealReport({id:randomUUID(),project:profile.project,sourceRevision:{sha:profile.revisionSha256},status,observations:[observation],evidence:guestEvidence(observation,profile),execution:{engine:'qemu-node-v1',kernelSha256:profile.kernelSha256,initrdSha256:profile.initrdSha256,cleanupVerified:true,network:'disabled',readOnly:true,resourceLimits:true},snapshotCleanupVerified:true,productionReady:false});
}
const attest=(r,c)=>attestNodeReport({report:r,expected:c,profile,workerPrivateKey:worker.privateKey});
const check=(bundle,c)=>verifyNodeReview({...bundle,expected:c,profile,workerPublicKey:worker.publicKey,reviewerPublicKey:reviewer.publicKey});
const review=(r,a,c,rerun=async()=>report(r.status))=>reviewNodeReport({report:r,attestation:a,expected:c,profile,workerPublicKey:worker.publicKey,reviewerPrivateKey:reviewer.privateKey,rerun});
async function directory(t){const root=await mkdtemp(join(tmpdir(),'node-review-'));t.after(()=>rm(root,{recursive:true,force:true}));return root;}
test('independent signed matching failure stays FAILED; mismatch is signed BLOCKED',async()=>{
 const c=context(),r=report('FAILED'),a=attest(r,c);let executions=0;
 const result=await review(r,a,c,async()=>{executions++;return report('FAILED');});
 assert.equal(executions,1);assert.equal(result.review.body.decision,'EVIDENCE_ACCEPTED');assert.equal(result.review.body.status,'FAILED');assert.equal(check({report:r,attestation:a,...result},c),true);
 const mismatch=await review(r,a,c,async()=>report('PASSED'));assert.equal(mismatch.review.body.decision,'BLOCKED');assert.equal(check({report:r,attestation:a,...mismatch},c),true);
});
test('changed context, revision, guest, signature, review evidence and same signing authority are rejected',async()=>{
 const c=context(),r=report(),a=attest(r,c),result=await review(r,a,c);
 for(const expected of [{...c,runId:randomUUID()},{...c,profileId:'other'},{...c,definitionSha256:'d'.repeat(64)},{...c,revisionSha256:'d'.repeat(64)}])assert.equal(verifyNodeAttestation({attestation:a,report:r,expected,profile,workerPublicKey:worker.publicKey}),false);
 const altered=structuredClone(r);altered.status='FAILED';assert.throws(()=>attest(altered,c));
 const forged=structuredClone(a);forged.signature='x'.repeat(88);assert.equal(check({report:r,attestation:forged,...result},c),false);
 const changed=structuredClone(result);changed.independent.execution.network='enabled';assert.equal(check({report:r,attestation:a,...changed},c),false);
 assert.equal(check({report:r,attestation:a,...result},context()),false);
 await assert.rejects(reviewNodeReport({report:r,attestation:a,expected:c,profile,workerPublicKey:worker.publicKey,reviewerPrivateKey:worker.privateKey,rerun:()=>assert.fail('same authority reran')}));
 await assert.rejects(review(r,a,c,async()=>r));
});
test('review receipt survives restart; changed or uncertain requests never replay',async t=>{
 const root=await directory(t),path=join(root,'db.sqlite'),request={expected:context(),report:report()};request.attestation=attest(request.report,request.expected);
 let j=new NodeReviewJournal(path),calls=0;
 const execute=async()=>{calls++;return review(request.report,request.attestation,request.expected);};
 const receipt=await j.review(request,execute);j.close();j=new NodeReviewJournal(path);
 assert.deepEqual(await j.review(request,execute),receipt);assert.equal(calls,1);
 await assert.rejects(j.review({...request,report:report()},execute));
 const uncertain={...request,expected:context()};await assert.rejects(j.review(uncertain,async()=>{throw Error('interrupted');}));j.close();j=new NodeReviewJournal(path);
 await assert.rejects(j.review(uncertain,()=>assert.fail('uncertain review reran')));j.close();
});
test('durable runtime revalidates signed stored evidence, blocks missing reviewer and detects tampering',async t=>{
 const root=await directory(t),bundleRoot=join(root,'bundles'),workspaceRoot=join(root,'workspace');await mkdir(workspaceRoot);let workerRuns=0,reviewRuns=0;
 const runtime=await createNodeProfileRuntime({profiles:[profile],workspaceRoot,snapshotRoot:join(root,'snapshots'),reportRoot:join(root,'reports'),bundleRoot,workerPrivateKey:worker.privateKey,reviewerPublicKey:reviewer.publicKey,checkCapacity:async()=>true,execute:async()=>{workerRuns++;return report('FAILED');},review:async body=>review(body.report,body.attestation,body.expected,async()=>{reviewRuns++;return report('FAILED');})});
 const j=new DurableExecution(join(root,'journal.sqlite'),{profiles:runtime.profiles});
 try{
  const queued=j.submit({profileId:profile.id,revisionSha256:profile.revisionSha256});
  const completed=await j.runNext({expectedRunId:queued.runId,checkCapacity:async()=>true});
  assert.equal(completed.state,'VERIFIED');assert.equal(completed.result.observation.status,'FAILED');assert.equal(workerRuns,1);assert.equal(reviewRuns,1);
  assert.equal(await runtime.verifyStored(completed.result.observation,queued),true);
  const path=join(bundleRoot,queued.runId+'.json'),bundle=JSON.parse(await readFile(path));delete bundle.review;await writeFile(path,JSON.stringify(bundle));
  assert.equal(await runtime.verifyStored(completed.result.observation,queued),false);
 }finally{j.close();}
 const unavailable=await createNodeProfileRuntime({profiles:[profile],workspaceRoot,snapshotRoot:join(root,'snapshots'),reportRoot:join(root,'reports'),bundleRoot,workerPrivateKey:worker.privateKey,reviewerPublicKey:reviewer.publicKey,checkCapacity:async()=>true,execute:async()=>report(),review:async()=>{throw Error('offline');}});
 const j2=new DurableExecution(join(root,'journal2.sqlite'),{profiles:unavailable.profiles});
 try{j2.submit({profileId:profile.id,revisionSha256:profile.revisionSha256});assert.equal((await j2.runNext({checkCapacity:async()=>true})).state,'BLOCKED');}finally{j2.close();}
});

test('restore an interrupted hold and signed receipt, then reconcile a lost worker reply exactly once',{timeout:15000},async t=>{
 const root=await directory(t),workspaceRoot=join(root,'workspace');
 await mkdir(workspaceRoot);
 let workerRuns=0,reviewRuns=0;
 const durableWorker=createDurableNodeWorker({database:join(root,'worker.sqlite'),execute:async expected=>{
  workerRuns++;
  const {integrity,...fixture}=report('FAILED');
  const metered=sealReport({...fixture,execution:{...fixture.execution,guestMilliseconds:240}});
  return {report:metered,attestation:attest(metered,expected)};
 }});
 const token='a'.repeat(64);
 const service=createNodeWorkerService({token,
  execute:(expected,signal)=>durableWorker.execute(expected,signal),lookup:expected=>durableWorker.lookup(expected)});
 const {port}=await service.listen();
 t.after(async()=>{
  await new Promise(resolve=>service.server.close(resolve));
  durableWorker.close();
 });
 const sender=createNodeWorkerClient({port,token});
 const dispatch=async (expected,signal)=>{
  await sender(expected,signal);
  throw Error('Fixture lost the reply after the worker committed');
 };
 dispatch.lookup=sender.lookup;
 const runtime=await createNodeProfileRuntime({profiles:[{...profile,traceTestId:'reviewed-node-suite'}],workspaceRoot,snapshotRoot:join(root,'snapshots'),
  reportRoot:join(root,'reports'),bundleRoot:join(root,'bundles'),workerPublicKey:worker.publicKey,
  dispatchWorker:dispatch,reviewerPublicKey:reviewer.publicKey,checkCapacity:async()=>true,
  review:async body=>review(body.report,body.attestation,body.expected,async()=>{reviewRuns++;return report('FAILED');})});
 const resources=new ApiResources(join(root,'resources.sqlite'));
 resources.configureExecutionCredits(true);
 const a={tenantId:'tenant-a',userId:'fixture-user',aal2:true,projects:['fixture'],permissions:['runs:submit','runs:read']};
 resources.applyExecutionCreditEvent({id:'entitlement',tenant:a.tenantId,kind:'ENTITLEMENT',generation:1,
  expires:Date.now()+600000,spendLimit:300000,simultaneous:1});
 resources.applyExecutionCreditEvent({id:'credit',tenant:a.tenantId,kind:'CREDIT',units:300000});
 const journal=new DurableExecution(join(root,'journal.sqlite'),{profiles:runtime.profiles});
 const api=createExecutionApi({journal,runtime,resources,profiles:[profile],creditMode:true,
  mayDispatch:async()=>true,checkCapacity:async()=>true,schedule:()=>{}});
 try{
  const queued=await api.submit(a,profile.project,'lost-reply');
  await api.pump();
  assert.equal(journal.get(queued.runId).state,'BLOCKED');
  assert.equal(resources.executionJob(queued.runId).state,'NEEDS_RECONCILIATION');
  assert.equal(resources.executionCreditUsage(a.tenantId).spent,0);
  assert.equal(workerRuns,1);
  assert.equal(reviewRuns,0);
  const backupSigner=generateKeyPairSync('ed25519'),encryptionKey=randomBytes(32);
  const backup=await createProtectedBackup({backupRoot:join(root,'backups'),encryptionKey,signingKey:backupSigner.privateKey,
   databases:['resources.sqlite','journal.sqlite','worker.sqlite'].map(name=>({name,path:join(root,name)}))});
  const restore=await restoreProtectedBackup({backupPath:backup.path,restoreRoot:join(root,'restores'),encryptionKey,
   signerPublicKey:backupSigner.publicKey,expectedManifestSha256:backup.manifestSha256});
  assert.equal(restore.activationAuthorized,false);
  const copiedResources=new ApiResources(join(restore.path,'resources.sqlite'));
  const copiedJournal=new DurableExecution(join(restore.path,'journal.sqlite'),{profiles:runtime.profiles});
  const copiedWorker=createDurableNodeWorker({database:join(restore.path,'worker.sqlite'),
   execute:()=>assert.fail('An inactive restored receipt must not run a worker')});
  try {
   assert.equal(copiedResources.executionJob(queued.runId).state,'NEEDS_RECONCILIATION');
   assert.deepEqual(copiedResources.executionCreditUsage(a.tenantId),resources.executionCreditUsage(a.tenantId));
   assert.equal(copiedJournal.get(queued.runId).state,'BLOCKED');
   const expected=Object.fromEntries(['runId','profileId','definitionSha256','revisionSha256'].map(key=>[key,queued[key]]));
   const copiedReceipt=copiedWorker.lookup(expected);
   assert.equal(copiedReceipt.status,'RECORDED');
   assert.equal(verifyNodeAttestation({...copiedReceipt.result,expected,profile,workerPublicKey:worker.publicKey}),true);
  } finally {
   copiedWorker.close();
   copiedJournal.close();
   copiedResources.close();
  }
  const unauthorized=createNodeWorkerClient({port,token:'b'.repeat(64)});
  await assert.rejects(unauthorized.lookup({runId:queued.runId}),/unavailable/);
  await api.pump();
  await api.pump();
  const recovered=await api.get(a,queued.runId);
  assert.equal(recovered.state,'VERIFIED');
  assert.equal(recovered.report.status,'FAILED');
  assert.equal(resources.executionCreditUsage(a.tenantId).spent,240);
  assert.equal(resources.executionCreditUsage(a.tenantId).held,0);
  assert.equal(workerRuns,1);
  assert.equal(reviewRuns,1);

  const revisionSha256=profile.revisionSha256,testId='reviewed-node-suite',environmentId='qemu-node-v1';
  const definitionSha256=nodeProfileDefinition(profile),componentId='app',requirementId='observed-app-behavior';
  const plan=createTraceabilityPlan({revisionSha256,requirements:[{id:requirementId,title:'Fixture behavior'}],
   tests:[{id:testId,environmentId,definitionSha256,requirementIds:[requirementId]}]});
  const system={catalogSemanticAnalysis:'NOT_IMPLEMENTED',
   components:[{id:componentId,revisionSha256,runStatus:'NOT_EXECUTED',semanticAnalysis:'NOT_IMPLEMENTED',
    proof:'NOT_A_PROOF',wholeSystem:'NOT_ASSURED'}],
   propertyManifest:{revisionSha256,properties:[{id:requirementId,componentIds:[componentId],assumptions:[]}]}};
  const assurancePath=join(root,'assurance.sqlite');
  const reopen=()=>new DurableExecution(assurancePath,{profiles:runtime.profiles});
  let assurance=reopen();
  const execute=(checkCapacity=()=>true)=>runWholeSystemAssurance(system,{plan,journal:assurance,
   bindings:[{testId,environmentId,definitionSha256,profileId:profile.id,componentId}],
   cycleId:'recover-reviewed',nodeRuntime:runtime,checkCapacity});
  try{
   assert.equal((await execute()).propertyTrace.properties[0].evidenceStatus,'UNRESOLVED');
   const [blocked]=assurance.historyPage().entries;
   assert.equal(blocked.state,'BLOCKED');
   assert.equal(workerRuns,2);
   assurance.close();assurance=reopen();
   assert.equal((await execute(()=>false)).propertyTrace.properties[0].evidenceStatus,'UNRESOLVED');
   assert.equal(reviewRuns,1);
   const results=await execute();
   assert.equal(results.execution.attempts,0);
   assert.equal(results.propertyTrace.properties[0].evidenceStatus,'REVIEWED_FINDING');
   assert.equal(results.propertyTrace.properties[0].reviewedRuntime.tests[0].evidence.runId,blocked.runId);
   assert.equal(assurance.historyPage().entries.length,1);
   assert.equal(workerRuns,2);
   assert.equal(reviewRuns,2);
   assert.equal(resources.executionCreditUsage(a.tenantId).spent,240);
  }finally{assurance.close();}
 }finally{
  await api.stop();
  journal.close();
  resources.close();
 }
});

for(const receiptStatus of ['FAILED','PASSED'])
test('cancel after durable worker commit retains hold until independently reviewed receipt; no worker redispatch '+receiptStatus,{timeout:15000},async t=>{
 const root=await directory(t),workspaceRoot=join(root,'workspace');
 await mkdir(workspaceRoot);
 let workerRuns=0,reviewRuns=0,committed,release;
 const ready=new Promise(resolve=>{committed=resolve;});
 const paused=new Promise(resolve=>{release=resolve;});
 const durableWorker=createDurableNodeWorker({database:join(root,'worker.sqlite'),execute:async expected=>{
  workerRuns++;
  const {integrity,...fixture}=report(receiptStatus);
  const metered=sealReport({...fixture,execution:{...fixture.execution,guestMilliseconds:240}});
  return {report:metered,attestation:attest(metered,expected)};
 }});
 const dispatch=async expected=>{
  const receipt=await durableWorker.execute(expected);
  committed();await paused;return receipt;
 };
 let receiptAvailable=false;
 dispatch.lookup=async expected=>receiptAvailable?durableWorker.lookup(expected):null;
 const runtime=await createNodeProfileRuntime({profiles:[profile],workspaceRoot,snapshotRoot:join(root,'snapshots'),
  reportRoot:join(root,'reports'),bundleRoot:join(root,'bundles'),workerPublicKey:worker.publicKey,
  dispatchWorker:dispatch,reviewerPublicKey:reviewer.publicKey,checkCapacity:async()=>true,
  review:async body=>review(body.report,body.attestation,body.expected,async()=>{reviewRuns++;return report(receiptStatus);})});
 const resources=new ApiResources(join(root,'resources.sqlite'));
 resources.configureExecutionCredits(true);
 const a={tenantId:'tenant-a',userId:'fixture-user',aal2:true,projects:['fixture'],permissions:['runs:submit','runs:read']};
 resources.applyExecutionCreditEvent({id:'entitlement',tenant:a.tenantId,kind:'ENTITLEMENT',generation:1,
  expires:Date.now()+600000,spendLimit:300000,simultaneous:1});
 resources.applyExecutionCreditEvent({id:'credit',tenant:a.tenantId,kind:'CREDIT',units:300000});
 const journal=new DurableExecution(join(root,'journal.sqlite'),{profiles:runtime.profiles});
 const api=createExecutionApi({journal,runtime,resources,profiles:[profile],creditMode:true,
  mayDispatch:async()=>true,checkCapacity:async()=>true,schedule:()=>{}});
 try{
  const job=await api.submit(a,profile.project,'cancel-receipt');
  const pending=api.pump();await ready;
  assert.equal(api.cancel(a,job.runId).status,'CANCEL_REQUESTED');
  release();await pending;
  const held=resources.executionCreditUsage(a.tenantId).held;
  assert.ok(held>0);
  await api.pump();
  assert.equal(resources.executionJob(job.runId).state,'NEEDS_RECONCILIATION');
  assert.equal(resources.executionCreditUsage(a.tenantId).held,held);
  assert.equal(resources.executionCreditUsage(a.tenantId).spent,0);
  assert.equal(reviewRuns,0);
  receiptAvailable=true;
  await api.pump();await api.pump();
  const recovered=await api.get(a,job.runId);
  if(receiptStatus==='PASSED'){
   assert.equal(recovered.state,'BLOCKED');
   assert.deepEqual(recovered.result,{reason:'CANCELLED_RECEIPT_RECONCILED'});
   assert.equal(recovered.report,undefined);
   assert.doesNotMatch(JSON.stringify(recovered),/PASSED/);
  }else{
  assert.equal(recovered.state,'VERIFIED');
  assert.equal(recovered.result.recovery.reason,'CANCEL_REQUESTED');
  assert.equal(recovered.report.status,'FAILED');
  }
  assert.equal(resources.executionCreditUsage(a.tenantId).spent,240);
  assert.equal(resources.executionCreditUsage(a.tenantId).held,0);
  assert.equal(workerRuns,1);assert.equal(reviewRuns,1);
 }finally{
  release();await api.stop();journal.close();resources.close();durableWorker.close();
 }
});

test('cancellation during partial cleanup keeps the hold while the worker receipt is uncertain',{timeout:15000},async t=>{
 const root=await directory(t),workspaceRoot=join(root,'workspace');
 await mkdir(workspaceRoot);
 let workerRuns=0,reviewRuns=0,started,failCleanup;
 const cleaning=new Promise(resolve=>{started=resolve;});
 const failed=new Promise(resolve=>{failCleanup=resolve;});
 const durableWorker=createDurableNodeWorker({database:join(root,'worker.sqlite'),execute:async()=>{
  workerRuns++;
  started();
  await failed;
  throw Error('PARTIAL_CLEANUP');
 }});
 const dispatch=async expected=>durableWorker.execute(expected);
 dispatch.lookup=async expected=>durableWorker.lookup(expected);
 const runtime=await createNodeProfileRuntime({profiles:[profile],workspaceRoot,snapshotRoot:join(root,'snapshots'),
  reportRoot:join(root,'reports'),bundleRoot:join(root,'bundles'),workerPublicKey:worker.publicKey,
  dispatchWorker:dispatch,reviewerPublicKey:reviewer.publicKey,checkCapacity:async()=>true,
  review:async body=>review(body.report,body.attestation,body.expected,async()=>{reviewRuns++;return report('FAILED');})});
 const resources=new ApiResources(join(root,'resources.sqlite'));
 resources.configureExecutionCredits(true);
 const a={tenantId:'tenant-a',userId:'fixture-user',aal2:true,projects:['fixture'],permissions:['runs:submit','runs:read']};
 resources.applyExecutionCreditEvent({id:'entitlement',tenant:a.tenantId,kind:'ENTITLEMENT',generation:1,
  expires:Date.now()+600000,spendLimit:300000,simultaneous:1});
 resources.applyExecutionCreditEvent({id:'credit',tenant:a.tenantId,kind:'CREDIT',units:300000});
 const journal=new DurableExecution(join(root,'journal.sqlite'),{profiles:runtime.profiles});
 const api=createExecutionApi({journal,runtime,resources,profiles:[profile],creditMode:true,
  mayDispatch:async()=>true,checkCapacity:async()=>true,schedule:()=>{}});
 try{
  const job=await api.submit(a,profile.project,'partial-cleanup');
  const pending=api.pump();
  await cleaning;
  assert.equal(api.cancel(a,job.runId).status,'CANCEL_REQUESTED');
  failCleanup();
  await pending;
  const expected={runId:job.runId,profileId:profile.id,definitionSha256:nodeProfileDefinition(profile),revisionSha256:profile.revisionSha256};
  assert.equal((await durableWorker.lookup(expected)).status,'UNCERTAIN');
  const held=resources.executionCreditUsage(a.tenantId).held;
  assert.ok(held>0);
  await api.pump();
  await api.pump();
  assert.equal(resources.executionJob(job.runId).state,'NEEDS_RECONCILIATION');
  assert.equal(resources.executionCreditUsage(a.tenantId).held,held);
  assert.equal(resources.executionCreditUsage(a.tenantId).spent,0);
  assert.equal(reviewRuns,0);
  assert.equal(workerRuns,1);
  const partial=report('FAILED');
  partial.execution.cleanupVerified=false;
  assert.throws(()=>attest(partial,expected),/not eligible/);
  dispatch.lookup=async()=>{throw Error('Replaced, interrupted or corrupt review');};
  await api.pump();
  assert.equal(resources.executionCreditUsage(a.tenantId).held,held);
  assert.equal(resources.executionCreditUsage(a.tenantId).spent,0);
  assert.equal(resources.executionJob(job.runId).state,'NEEDS_RECONCILIATION');
 }finally{
  failCleanup();
  await api.stop();
  journal.close();
  resources.close();
  durableWorker.close();
 }
});

test('independent review requires reproducible named cases, not just matching exit codes',async()=>{
 for(const status of ['PASSED','FAILED']){
  const c=context(),r=report(status),a=attest(r,c);
  const mismatch=await review(r,a,c,async()=>report(status,'other check'));
  assert.equal(mismatch.review.body.decision,'BLOCKED');
  assert.equal(check({report:r,attestation:a,...mismatch},c),true);
  for(const edit of [
   evidence=>{delete evidence.nodeSuite;delete evidence.nodeCases;},
   evidence=>{evidence.stdoutStderr=evidence.stdoutStderr.replace('1..1','1..2');},
   evidence=>{evidence.stdoutStderr=evidence.stdoutStderr.replace('# tests 1','# tests 0');},
   evidence=>{evidence.stdoutStderr=evidence.stdoutStderr.replace('ok 1 - fixture','');}
  ]){
   const {integrity,...body}=structuredClone(r);
   edit(body.observations[0].evidence);
   assert.throws(()=>attest(sealReport(body),c),/not eligible/);
  }
 }
});

function nestedOutput(status){
 const fixture=fileURLToPath(new URL('./fixtures/reviewed-nested.mjs',import.meta.url));
 const args=['--test-reporter=tap',fixture,status==='PASSED'?'success':'failure'];
 const run=spawnSync(process.execPath,args,{env:{NODE_TEST_CONTEXT:undefined},encoding:'utf8',timeout:15000,maxBuffer:32768});
 assert.equal(run.status,status==='PASSED'?0:1,run.stderr);
 assert.match(run.stdout,/# tests 5\r?\n# suites 1/);
 return run.stdout;
}
function withTap(status,stdout){
 const {integrity,...body}=report(status);
 const observation=makeObservation({...body.observations[0],runnerResult:{
  exitCode:body.observations[0].exitCode,output:stdout,nodeSuite:true,nodeCases:readNodeTapSummary(stdout)
 }});
 return sealReport({...body,observations:[observation],evidence:guestEvidence(observation,profile)});
}

test('real nested Node TAP passes and failures agree across independent runs, including literal directive names',async()=>{
 for(const status of ['PASSED','FAILED']){
  const c=context(),workerRecord=withTap(status,nestedOutput(status));
  const signed=attest(workerRecord,c);
  const result=await review(workerRecord,signed,c,async()=>withTap(status,nestedOutput(status)));
  assert.equal(result.review.body.decision,'EVIDENCE_ACCEPTED');
  assert.equal(result.review.body.status,status);
  assert.equal(check({...result,report:workerRecord,attestation:signed},c),true);
 }
});

test('raw TAP with a hidden directive, malformed hierarchy or contradictory footer is refused',()=>{
 const output=nestedOutput('PASSED');
 for(const altered of [
  output.replace('ok 1 - first','ok 1 - first # SKIP'),
  output.replace('ok 1 - first','ok 1 - first # TODO optional'),
  output.replace('ok 2 - second','ok 1 - second'),
  output.replace('ok 1 - first','not ok 1 - first'),
  output.replaceAll('first','first # SKIP'),
  output.replace('ok 1 - bounded suite','not ok 1 - bounded suite'),
  output.replace('ok 1 - bounded suite','ok 1 - bounded suite # TODO'),
  output.replace('1..2','1..0'),
  output.replace('1..2','Bail out! incomplete'),
  output.replace('1..2','Bail out! incomplete\n        1..2'),
  output.replace('# Subtest: first','# Subtest: missing'),
  output.replace("type: 'suite'","type: 'test'"),
  output.replace('TAP version 13',''),
  output+'not ok 3 - trailing\n',
 ]){
  assert.notEqual(altered,output);
  assert.throws(()=>attest(withTap('PASSED',altered),context()),/not eligible/);
 }
});

test('VM review binds serial evidence, stream bytes and the observation to distinct guest boots',async()=>{
 for(const alter of [
  evidence=>{delete evidence.serialStdout;},
  evidence=>{evidence.serialStdout+=evidence.serialStdout;},
  evidence=>{evidence.stdoutBase64+='=';},
  evidence=>{evidence.stderrBase64='eA==';},
  evidence=>{evidence.output='other';},
  evidence=>{evidence.verificationFailure='mismatch';},
  evidence=>{evidence.serialStdout=report('FAILED').evidence.serialStdout;},
 ]){
  const {integrity,...body}=report();
  alter(body.evidence);
  assert.throws(()=>attest(sealReport(body),context()),/not eligible/);
 }
 const c=context(),r=report(),a=attest(r,c);
 const {integrity,...body}=r;
 const contradictory=sealReport({...body,checks:[{status:'FAILED',exitCode:1}]});
 assert.throws(()=>attest(contradictory,c),/not eligible/);
 const replay=await review(r,a,c,async()=>sealReport({...body,id:randomUUID()}));
 assert.equal(replay.review.body.decision,'BLOCKED');
});

test('signed language totals bind both VM runs to one reviewed inventory',async()=>{
 const c=context();
 const enrolled={schemaVersion:1,scope:'SOURCE_IDENTIFICATION_ONLY',revisionSha256:c.revisionSha256,
  inventorySha256:'d'.repeat(64),fileCount:2,languages:[{id:'javascript',files:1}],conflicts:0,unidentified:1,
  excluded:0,semanticAnalysis:'NOT_PERFORMED'};
 function identified(fields={}){
  const {integrity,...body}=report();
  return sealReport({...body,sourceRevision:{...body.sourceRevision,fileCount:2},languageInventory:{...enrolled,...fields}});
 }
 const r=identified(),a=attest(r,c);
 for(const anomaly of [{conflicts:1},{semanticAnalysis:'COMPLETE'},{revisionSha256:'f'.repeat(64)}]){
  assert.throws(()=>attest(identified(anomaly),c),/not eligible/);
 }
 for(const [rerun,decision] of [[()=>identified(),'EVIDENCE_ACCEPTED'],
  [()=>identified({inventorySha256:'a'.repeat(64)}),'BLOCKED'],[()=>report(),'BLOCKED']]){
  const result=await review(r,a,c,rerun);
  assert.equal(result.review.body.decision,decision);
  assert.equal(check({report:r,attestation:a,...result},c),true);
 }
});

test('a changed nested TAP verdict cannot conceal failed diagnostics or missing timings',async()=>{
 const pass=nestedOutput('PASSED'),failure=nestedOutput('FAILED');
 const disguised=failure.replaceAll('not ok ','ok ').replace('# pass 3','# pass 5').replace('# fail 2','# fail 0');
 assert.match(disguised,/failureType: 'testCodeFailure'/);
 assert.match(disguised,/code: 'ERR_ASSERTION'/);
 const c=context(),workerReport=withTap('PASSED',pass),signature=attest(workerReport,c);
 for(const output of [disguised,
  pass.replace("type: 'test'","type: 'test'\n          failureType: 'testCodeFailure'"),
  pass.replace("type: 'suite'","type: 'suite'\n  error: '1 subtest failed'"),
  pass.replace("type: 'test'","type: 'test'\n          code: 'ERR_ASSERTION'"),
  pass.replace(/ +duration_ms: .*\r?\n/,''),
  pass.replace(/duration_ms: .*/, 'duration_ms: -2'),
  pass.replace(/duration_ms: .*/, 'duration_ms: 1\n          duration_ms: 2'),
  pass.replace(/# duration_ms .*/, '# duration_ms '+'9'.repeat(340)),
 ]){
  assert.notEqual(output,pass);
  const altered=withTap('PASSED',output);
  assert.throws(()=>attest(altered,c),/not eligible/);
  await assert.rejects(review(workerReport,signature,c,async()=>altered),/Independent execution unavailable/);
 }
});

function editReport(record,change){
 const {integrity,...body}=structuredClone(record);
 change(body);
 return sealReport(body);
}

// Match the full version 1 VM envelope. The TAP payload and serial frame are
// controlled fixtures. The VM integration lane uses the real guest runner.
function vmFixture(c,status='PASSED'){
 return editReport(report(status),r=>{
  Object.assign(r,{
   schemaVersion:1,profile:'node-built-in-tests',
   sourceRevision:{...r.sourceRevision,status:'SNAPSHOT_VERIFIED',algorithm:'sha256',manifestVersion:1,fileCount:1,bytes:100},
   startedAt:'2026-01-01T00:00:00.000Z',finishedAt:'2026-01-01T00:00:01.000Z',
   checks:[{name:'VM Node.js built-in test suite',status,exitCode:r.observations[0].exitCode}],
   scope:'Observed named command inside a pinned VM; not a product certificate or universal isolation guarantee.',
  });
  r.execution.guestMilliseconds=500;
  if(c){
   r.languageInventory={schemaVersion:1,scope:'SOURCE_IDENTIFICATION_ONLY',revisionSha256:c.revisionSha256,
    inventorySha256:'e'.repeat(64),fileCount:1,languages:[{id:'javascript',files:1}],conflicts:0,unidentified:0,
    excluded:0,semanticAnalysis:'NOT_PERFORMED'};
   r.executionContext=structuredClone(c);
   r.execution.contextNonce=randomBytes(32).toString('hex');
   const marker='TESTLAB_VM_RESULT:';
   const frame=JSON.parse(Buffer.from(r.evidence.serialStdout.slice(marker.length),'base64'));
   frame.challenge=nodeBootChallenge(c,r.execution.contextNonce);
   r.evidence.serialStdout=marker+Buffer.from(JSON.stringify(frame)).toString('base64')+'\n';
  }
 });
}

test('review requires complete controls, source identity and consistent VM measurement',async()=>{
 const c=context(),r=vmFixture(c),a=attest(r,c);
 const reference=vmFixture(c);
 for(const change of [
  b=>{b.id=[b.id];}, b=>{b.profile='different-tests';}, b=>{b.deploymentAuthorized=true;},
  b=>{b.certified='yes';}, b=>{b.runId=randomUUID();}, b=>{b.definitionSha256='a'.repeat(64);},
  b=>{b.scope='certified';}, b=>{delete b.schemaVersion;}, b=>{b.schemaVersion=2;},
  b=>{delete b.observations[0].timedOut;}, b=>{delete b.evidence.serialStderr;},
  b=>{b.observations[0].reason='Node test assertions failed: 1';},
  b=>{b.execution.testTimeoutMs=60000;}, b=>{delete b.execution.resourceLimits;},
  b=>{b.sourceRevision.status='UNVERIFIED';}, b=>{b.sourceRevision.fileCount=-1;},
  b=>{delete b.languageInventory;}, b=>{delete b.sourceRevision.bytes;}, b=>{b.sourceRevision.bytes=268435457;},
  b=>{delete b.checks;}, b=>{b.checks[0].name='different suite';},
  b=>{b.checks[0].exitCode=1;}, b=>{b.startedAt=b.finishedAt;},
  b=>{delete b.finishedAt;}, b=>{b.finishedAt='2026-02-30T00:00:00.000Z';},
  b=>{delete b.execution.guestMilliseconds;},
  ...[0,-1,1.5,'10',1002,180001].map(value=>b=>{b.execution.guestMilliseconds=value;})
 ]){
  const altered=editReport(reference,change);
  assert.throws(()=>attest(altered,c),/not eligible/,String(change));
  await assert.rejects(review(r,a,c,async()=>altered),/Independent execution unavailable/,String(change));
 }
 const differentBytes=editReport(reference,b=>{b.sourceRevision.bytes++;});
 assert.equal((await review(r,a,c,async()=>differentBytes)).review.body.decision,'BLOCKED');
});

test('boot challenge binds both reports to the requested job and definition before signing and when reopening',async()=>{
 const c=context(),other=context();
 const keys={workerPublicKey:worker.publicKey,reviewerPublicKey:reviewer.publicKey,requireExecutionContext:true};
 for(const status of ['PASSED','FAILED']){
  const r=vmFixture(c,status),independent=vmFixture(c,status);
  const inputs={expected:c,profile,report:r,...keys};
  const attestation=attestNodeReport({...inputs,workerPrivateKey:worker.privateKey});
  const result=await reviewNodeReport({...inputs,attestation,reviewerPrivateKey:reviewer.privateKey,rerun:async()=>independent});
  assert.equal(result.review.body.decision,'EVIDENCE_ACCEPTED');
  assert.equal(result.review.body.status,status);
  const bundle={...inputs,attestation,...result};
  assert.equal(verifyNodeReview(bundle),true);
  assert.equal(verifyNodeReview({...bundle,expected:other}),false);
  assert.throws(()=>attest(r,other),/not eligible/);
  const changed={...profile,testTimeoutMs:60000};
  const expected={...c,definitionSha256:nodeProfileDefinition(changed)};
  assert.throws(()=>attestNodeReport({...inputs,profile:changed,expected,workerPrivateKey:worker.privateKey}),/not eligible/);
  for(const change of [
   b=>{b.executionContext.runId=other.runId;}, b=>{b.executionContext.definitionSha256=expected.definitionSha256;},
   b=>{b.executionContext.profileId='another';}, b=>{b.executionContext.revisionSha256='d'.repeat(64);},
   b=>{b.executionContext.extra=true;}, b=>{delete b.executionContext;},
   b=>{b.execution.contextNonce='d'.repeat(64);}, b=>{delete b.execution.contextNonce;},
   b=>{b.evidence.serialStdout=vmFixture(other,status).evidence.serialStdout;}
  ]){
   const altered=editReport(independent,change);
   assert.throws(()=>attest(altered,c),/not eligible/,String(change));
   await assert.rejects(review(r,attestation,c,async()=>altered),/Independent execution unavailable/,String(change));
  }
 }
});

test('legacy evidence is accepted only as an unbound pair outside mandatory boot verification',async()=>{
 const c=context(),legacy=vmFixture(),a=attest(legacy,c),r=vmFixture(c);
 const oldReview=await review(legacy,a,c,async()=>vmFixture());
 const old={report:legacy,attestation:a,...oldReview};
 assert.equal(oldReview.review.body.decision,'EVIDENCE_ACCEPTED');
 assert.equal(check(old,c),true);
 assert.equal(check({...old,requireExecutionContext:true},c),false);
 const inputs={expected:c,profile,report:legacy,attestation:a,requireExecutionContext:true,workerPublicKey:worker.publicKey};
 assert.throws(()=>attestNodeReport({...inputs,workerPrivateKey:worker.privateKey}),/not eligible/);
 assert.equal(verifyNodeAttestation(inputs),false);
 await assert.rejects(reviewNodeReport({...inputs,reviewerPrivateKey:reviewer.privateKey,rerun:()=>assert.fail('legacy dispatch')}),/review refused/);
 await assert.rejects(review(legacy,a,c,async()=>r),/Independent execution unavailable/);
 await assert.rejects(review(r,attest(r,c),c,async()=>legacy),/Independent execution unavailable/);
});
