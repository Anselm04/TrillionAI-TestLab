import assert from 'node:assert/strict';
import {test} from 'node:test';
import {createHash,generateKeyPairSync,randomUUID} from 'node:crypto';
import {createPythonRuntimeEvidenceRole,createReviewedPythonRuntimeProfile} from '../src/python-runtime-reviewed-profile.js';
import {createReviewedCapabilityRegistry} from '../src/capability-registry.js';
import {DurableExecution} from '../src/durable-execution.js';
import {runWholeSystemAssurance, assessWholeSystemReviewedRuntime} from '../src/whole-system-assurance.js';
import * as controller from '../src/python-project-controller-runtime.js';
import {recoverReviewedNodeRun} from '../src/node-review-recovery.js';
import {createFormalEvidenceWorker,createFormalEvidenceReviewer} from '../src/formal-evidence.js';
import {formalDigest,normalizeFormalModel} from '../src/formal-model.js';
import {openFormalResultsCatalog} from '../src/formal-results-catalog.js';
import {wholeSystemScopeContextSha256,wholeSystemFormalCycleSha256,journalPlanScopeDigest} from '../src/whole-system-cycle-scope.js';
import {createExecutionApi} from '../src/execution-api.js';
import {ApiResources} from '../src/api-resources.js';
import {maximumGuestMilliseconds} from '../src/execution-credits.js';
import {mkdtemp,writeFile,chmod,readFile,rm,lstat,readdir} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {signPythonToolchainApproval} from '../src/python-toolchain-trust.js';
import {readStoredReport} from '../src/core.js';
import {sealReport} from '../src/evidence.js';
import * as runtime from '../src/vm-python-ast-runner.js';
const hash=v=>createHash('sha256').update(v).digest('hex');
const revisionSha256=hash('project-fixture');
const file=(path,text)=>({path,sourceSha256:hash(text),sourceBase64:Buffer.from(text).toString('base64')});
const files=[file('maths.py','def double(value): return value * 2\n'),file('tests/test_maths.py','from maths import double\n')];
const request=overrides=>Buffer.from(JSON.stringify({schemaVersion:1,revisionSha256,testModule:'tests.test_maths',files,...overrides}));
const challenge='a'.repeat(64), toolchainManifest={runtimeSha256:'b'.repeat(64)};

test('approved Python project inventory binds exact files, order and selected test module',()=>{
 const plan=runtime.registerPythonProjectFixture(request(),{expectedTests:2});
 assert.equal(plan.revisionSha256,revisionSha256);assert.equal(plan.testModule,'tests.test_maths');assert.equal(plan.expectedTests,2);
 assert.equal(plan.inventoryDigest,runtime.registerPythonProjectFixture(request({files:[...files].reverse()}),{expectedTests:2}).inventoryDigest);
 assert.notEqual(plan.inventoryDigest,runtime.registerPythonProjectFixture(request({files:[file('maths.py','changed'),files[1]]}),{expectedTests:2}).inventoryDigest);
 for(const bad of [{files:[files[0],files[0]]},{files:[file('../escape.py','x'),files[1]]},{files:[file('pkg/data.txt','x'),files[1]]},{files:[{...files[0],sourceSha256:'f'.repeat(64)},files[1]]},{testModule:'tests.missing'},{testModule:'os'},{files:[]},{files:[...files,file('Tests/test_maths.py','x')]},{args:['-c','arbitrary']}])assert.throws(()=>runtime.registerPythonProjectFixture(request(bad),{expectedTests:2}),/project|inventory|source|fixture/i);
 assert.throws(()=>runtime.registerPythonProjectFixture(request(),{expectedTests:0}),/fixture/i);
});
function guest(plan,summary,overrides={}){
 const report={schemaVersion:3,challenge,revisionSha256,inputVerified:true,toolchainVerified:true,inventoryDigest:plan.inventoryDigest,testModule:plan.testModule,runtimeSha256:toolchainManifest.runtimeSha256,childUid:1000,childGid:1000,cleanupVerified:true,timedOut:false,truncated:false,workerExitCode:0,stdoutBase64:Buffer.from(JSON.stringify(summary)+'\n').toString('base64'),stderrBase64:'',...overrides};
 return {exitCode:0,cleanupVerified:true,stdout:'TESTLAB_PYTHON_PROJECT_RESULT:'+Buffer.from(JSON.stringify(report)).toString('base64')};
}
const summary={schemaVersion:1,testModule:'tests.test_maths',testsRun:2,failures:0,errors:0,skipped:0,expectedFailures:0,unexpectedSuccesses:0};
test('Python multi-file suite requires expected test count, actual result and verified cleanup',()=>{
 const plan=runtime.registerPythonProjectFixture(request(),{expectedTests:2});
 const context={challenge,toolchainManifest,runtimeProject:plan};
 const pass=runtime.parsePythonProjectGuestResult(guest(plan,summary),context);
 assert.equal(pass.exitCode,0);assert.equal(pass.projectStatus,'TESTS_PASSED');assert.equal(pass.testSummary.testsRun,2);assert.equal(pass.proof,'NOT_A_PROOF');
 const failed=runtime.parsePythonProjectGuestResult(guest(plan,{...summary,failures:1},{workerExitCode:1}),context);
 assert.equal(failed.exitCode,1);assert.equal(failed.projectStatus,'TESTS_FAILED');
 for(const [candidate,overrides] of [[{...summary,testsRun:0},{}],[{...summary,testsRun:1},{}],[{...summary,skipped:2},{}],[{...summary,expectedFailures:1},{}],[{...summary,failures:1},{}],[summary,{workerExitCode:1}],[summary,{cleanupVerified:false}],[summary,{testModule:'tests.other'}],[summary,{inventoryDigest:'f'.repeat(64)}],[summary,{childUid:0}],[summary,{timedOut:true}],[summary,{stderrBase64:'eA=='}],[summary,{stdoutBase64:Buffer.from(JSON.stringify(summary)).toString('base64')}]]){
  const blocked=runtime.parsePythonProjectGuestResult(guest(plan,candidate,overrides),context);assert.equal(blocked.exitCode,null,JSON.stringify(blocked));
 }
});

test('host stages the exact multi-file inventory, selects only approved no-network guest, and retains bounded evidence',async t=>{
 const originalUmask=process.umask(0o077);t.after(()=>process.umask(originalUmask));
 const root=await mkdtemp(join(tmpdir(),'testlab-python-project-host-'));t.after(()=>rm(root,{recursive:true,force:true}));
 const kernel=join(root,'kernel'),initrd=join(root,'initrd'),workspaceRoot=join(root,'workspace'),reportRoot=join(root,'reports');
 await writeFile(kernel,'kernel');await chmod(kernel,0o444);await writeFile(initrd,'initrd');await chmod(initrd,0o444);
 const toolchain={schemaVersion:1,pythonVersion:'3.12.8',baseImage:'python@sha256:'+hash('base'),analyzerSha256:hash('analyzer'),grammarSha256:hash('grammar'),runtimeSha256:toolchainManifest.runtimeSha256,kernelSha256:hash('kernel'),initrdSha256:hash('initrd')};
 const {publicKey,privateKey}=generateKeyPairSync('ed25519'),now=Date.now();
 const approval=signPythonToolchainApproval({manifest:toolchain,privateKey,approvalId:'project-fixture-ci',notBefore:now-1000,notAfter:now+60000});
 const runtimeProject=runtime.registerPythonProjectFixture(request(),{expectedTests:2});
 let boots=0;
 const isoRunner=async(binary,args)=>{
  assert.equal(binary,'/usr/bin/genisoimage');const sourceDir=args.find(x=>x.startsWith('source=')).slice(7);
  const manifest=JSON.parse(await readFile(args.find(x=>x.startsWith('manifest.json=')).slice(14),'utf8'));
  assert.equal(manifest.version,3);assert.equal(manifest.inventoryDigest,runtimeProject.inventoryDigest);assert.equal(manifest.testModule,runtimeProject.testModule);
  assert.deepEqual(manifest.entries.map(row=>row.path),['maths.py','tests/test_maths.py']);
  for(const entry of manifest.entries){const path=join(sourceDir,entry.path);assert.equal(hash(await readFile(path)),entry.sha256);assert.equal((await lstat(path)).mode&0o777,0o444);}
  assert.equal((await lstat(sourceDir)).mode&0o777,0o755);
  assert.equal((await lstat(join(sourceDir,'tests'))).mode&0o777,0o755);
  await writeFile(args[args.indexOf('-o')+1],'synthetic read-only iso');
  return {exitCode:0,cleanupVerified:true};
 };
 const runner=async(binary,args)=>{
  boots++;assert.equal(binary,'/usr/bin/qemu-system-x86_64');assert.equal(args[args.indexOf('-nic')+1],'none');assert.match(args.at(-1),/readonly=on$/);
  const append=args[args.indexOf('-append')+1];assert.match(append,/testlab_profile=runtime-project$/);
  return guest(runtimeProject,summary,{challenge:/testlab_challenge=([a-f0-9]{64})/.exec(append)[1]});
 };
 const execute=runtime.createPythonProjectFixtureExecutor({kernel,initrd,workspaceRoot,reportRoot,toolchainManifest:toolchain,toolchainApproval:approval,toolchainTrust:{publicKey},runtimeProject,runner,isoRunner});
 await assert.rejects(execute({request:request({files:[file('maths.py','wrong'),files[1]]})}),/Approved Python project fixture scope/);
 assert.equal(boots,0);
 const result=await execute({request:request()});assert.equal(result.exitCode,0,JSON.stringify(result));assert.equal(result.projectStatus,'TESTS_PASSED');assert.equal(result.cleanupVerified,true);assert.equal(boots,1);
 const record=await readStoredReport(reportRoot,result.reportId);assert.equal(record.sourceInventorySha256,runtimeProject.inventoryDigest);assert.equal(record.testModule,runtimeProject.testModule);assert.equal(record.productionReady,false);assert.deepEqual(await readdir(workspaceRoot),[]);
 const a=generateKeyPairSync('ed25519'),b=generateKeyPairSync('ed25519');
 const options={profileId:'approved-python-project',testId:'project-suite',environmentId:'qemu-python-ast-v1',projectRequest:request(),runtimeProject,toolchainManifest:toolchain};
 function role(name,key){return createPythonRuntimeEvidenceRole({...options,role:name,privateKey:key,execute,readReport:id=>readStoredReport(reportRoot,id)});}
 const profile= createReviewedPythonRuntimeProfile({...options,workerPublicKey:a.publicKey,reviewerPublicKey:b.publicKey,collect:role('worker',a.privateKey),review:role('reviewer',b.privateKey),checkCapacity:()=>true});
 const context={runId:randomUUID(),profileId:profile.id,definitionSha256:profile.definitionSha256,revisionSha256};
 const observation=await profile.execute(context);assert.equal(boots,3);assert.equal(observation.status,'PASSED');assert.equal(observation.report.behavior.testSummary.testsRun,2);assert.equal(await profile.verify(observation,context),true);
 const tampered=structuredClone(observation);tampered.report.worker.body.behavior.testSummary.testsRun=200;assert.equal(await profile.verify(tampered,context),false);

 const scope={tenantId:'tenant-approved',projectId:'project-python'};
 const scopedOptions={...options,scope};
 function scopedRole(name,key){return createPythonRuntimeEvidenceRole({...scopedOptions,role:name,privateKey:key,execute,readReport:id=>readStoredReport(reportRoot,id)});}
 const scopedProfile=createReviewedPythonRuntimeProfile({...scopedOptions,workerPublicKey:a.publicKey,reviewerPublicKey:b.publicKey,collect:scopedRole('worker',a.privateKey),review:scopedRole('reviewer',b.privateKey),checkCapacity:()=>true});
 assert.deepEqual(scopedProfile.scope,scope);assert.notEqual(scopedProfile.definitionSha256,profile.definitionSha256);
 const registry=createReviewedCapabilityRegistry({scope,revisionSha256,registrations:[{scope,revisionSha256,profile:scopedProfile,testId:'project-suite',environmentId:'qemu-python-ast-v1',componentId:'python',domain:'functional',requirementIds:['python-project']} ]});
 let journal=new DurableExecution(join(root,'scoped.sqlite'),{profiles:registry.profiles,scope});
 const principal={local:false,tenantId:scope.tenantId,userId:'fixture-user',projects:[scope.projectId],permissions:['runs:read','runs:submit']};
 const input={catalogSemanticAnalysis:'NOT_IMPLEMENTED',components:[{id:'python',revisionSha256,semanticAnalysis:'NOT_IMPLEMENTED',proof:'NOT_A_PROOF',wholeSystem:'NOT_ASSURED',runStatus:'NOT_EXECUTED'}],propertyManifest:{revisionSha256,properties:[{id:'python-project',componentIds:['python'],assumptions:['bounded approved fixture']}]}};
 const run=overrides=>runWholeSystemAssurance(input,{registry,journal,requirements:[{id:'python-project',title:'Approved Python project tests'}],principal,cycleId:'scoped-python',checkCapacity:()=>true,...overrides});
 try{
  await assert.rejects(run({principal:{...principal,tenantId:'foreign'}}),/ACCESS_DENIED/);assert.equal(boots,3);
  const fulfilled=await run();assert.equal(fulfilled.execution.coverage.tests[0].status,'PASSED');assert.equal(boots,5);
  const jobId=fulfilled.propertyTrace.properties[0].reviewedRuntime.tests[0].evidence.runId;
  const metered=journal.get(jobId).result.observation;
  assert.deepEqual(metered.report.worker.body.projectScope,scope);assert.deepEqual(metered.report.reviewer.body.projectScope,scope);
  assert.equal(metered.report.meter.unit,'guest-millisecond');assert.equal(metered.report.meter.workerGuestMilliseconds,metered.report.worker.body.guestMilliseconds);assert.ok(metered.report.meter.workerGuestMilliseconds>0);assert.equal(metered.report.meter.billingAuthorized,false);
  const changed=structuredClone(metered);changed.report.worker.body.guestMilliseconds++;
  assert.equal(await scopedProfile.verify(changed,{runId:jobId,profileId:scopedProfile.id,definitionSha256:scopedProfile.definitionSha256,revisionSha256}),false);
  journal.close();journal=new DurableExecution(join(root,'scoped.sqlite'),{profiles:registry.profiles,scope});
  assert.equal((await run()).execution.attempts,0);assert.equal(boots,5);
 }finally{journal.close();}

 const otherScope={...scope,projectId:'other-project'};
 const wrongRole=createPythonRuntimeEvidenceRole({...scopedOptions,scope:otherScope,role:'worker',privateKey:a.privateKey,execute,readReport:id=>readStoredReport(reportRoot,id)});
 const ctx={runId:randomUUID(),profileId:scopedProfile.id,definitionSha256:scopedProfile.definitionSha256,revisionSha256};
 await assert.rejects(wrongRole(ctx),/scope mismatch/);assert.equal(boots,5);
 const excessive=createPythonRuntimeEvidenceRole({...scopedOptions,role:'worker',privateKey:a.privateKey,execute,readReport:async id=>{
  const {integrity,...raw}=await readStoredReport(reportRoot,id);return sealReport({...raw,execution:{...raw.execution,guestMilliseconds:180001}});
 }});
 await assert.rejects(excessive(ctx),/meter exceeds enrolled bound/);assert.equal(boots,6);

 // The protected controller has no private role keys; the callbacks record
 // independently signed receipts exactly as the protected role services do.
 const receipts=[new Map(),new Map()];
 function recorded(callback,index){const run=async(ctx,signal)=>{const value=await callback(ctx,signal);receipts[index].set(ctx.runId,value);return value;};run.lookup=async ctx=>receipts[index].has(ctx.runId)?{status:'RECORDED',result:receipts[index].get(ctx.runId)}:{status:'NOT_FOUND'};return run;}
 const remoteProfile=createReviewedPythonRuntimeProfile({...scopedOptions,workerPublicKey:a.publicKey,reviewerPublicKey:b.publicKey,collect:recorded(scopedRole('worker',a.privateKey),0),review:recorded(scopedRole('reviewer',b.privateKey),1),checkCapacity:()=>true});
 const controllerRuntime=await controller.createPythonProjectControllerRuntime({scope,profiles:[remoteProfile],bundleRoot:join(root,'controller-bundles')});
 const interruptedProfile={...controllerRuntime.profiles[0],async execute(ctx,signal){await controllerRuntime.profiles[0].execute(ctx,signal);throw Error('simulated journal interruption after both role receipts');}};
 const recoverJournal=new DurableExecution(join(root,'controller-run.sqlite'),{profiles:[interruptedProfile],scope});
 const enrolledRequirements=[{id:'python-project',title:'Approved Python project tests'}];
 const enrolledRegistry=createReviewedCapabilityRegistry({scope,revisionSha256,registrations:[{
  scope,revisionSha256,profile:controllerRuntime.profiles[0],testId:'project-suite',environmentId:'qemu-python-ast-v1',
  componentId:'python',domain:'functional',requirementIds:['python-project'],
 }]});
 const cycleBinding=enrolledRegistry.plan(enrolledRequirements),cycleId='python-offline-formal';
 const scopeContextSha256=wholeSystemScopeContextSha256({projectScope:scope,properties:input.propertyManifest.properties.map(p=>({
  ...p,components:p.componentIds.map(id=>({id})),
 })),componentByTest:new Map([['project-suite','python']]),formalByProperty:new Map([['python-project',['python']]])});
 const cycleSha256=wholeSystemFormalCycleSha256({cycleId,planSha256:cycleBinding.plan.planSha256,scopeContextSha256});
 const scopeDigest=journalPlanScopeDigest(cycleBinding.plan.planSha256,new Map([['project-suite',remoteProfile.id]]),scopeContextSha256);
 try{
  const queued=recoverJournal.submit({profileId:remoteProfile.id,revisionSha256,planCycle:{cycleId,scopeDigest,testId:'project-suite'}});await recoverJournal.runNext({expectedRunId:queued.runId,checkCapacity:()=>true});
  const blocked=recoverJournal.get(queued.runId);assert.equal(blocked.state,'BLOCKED');assert.equal(boots,8);
  // New empty bundle root models loss of controller cache; signed role
  // receipts can be looked up under the exact original run without another VM.
  const reopened=await controller.createPythonProjectControllerRuntime({scope,profiles:[remoteProfile],bundleRoot:join(root,'reopened-bundles')});
  const restored=await recoverReviewedNodeRun({job:blocked,journal:recoverJournal,runtime:reopened});assert.ok(restored);assert.equal(restored.job.state,'VERIFIED');assert.equal(boots,8);
  const evidence=await reopened.settlementEvidence(restored.job.result.observation,restored.job,restored.bundle);
  assert.equal(evidence.unit,'guest-millisecond');assert.equal(evidence.guestMilliseconds,restored.job.result.observation.report.meter.workerGuestMilliseconds);assert.equal(evidence.billingAuthorized,false);
  assert.equal(await reopened.verifyStored(restored.job.result.observation,restored.job,restored.bundle),true);
  // Read-only whole-system assessment of the protected, independently signed
  // Python receipt. The run UUID is deliberately distinct from its digest.
  const reviewed=restored.job.result.observation;
  assert.notEqual(reviewed.evidenceId,reviewed.runId);
  const offlineRegistry=createReviewedCapabilityRegistry({scope,revisionSha256,registrations:[{
   scope,revisionSha256,profile:reopened.profiles[0],testId:reviewed.testId,environmentId:reviewed.environmentId,
   componentId:'python',domain:'functional',requirementIds:['python-project'],
  }]});
  const offlineRequirements=[{id:'python-project',title:'Approved Python project tests'}];
  const reader={...principal,permissions:['runs:read']};
  const linked={...input,components:[{...input.components[0],runtimeEvidence:[{
   testId:reviewed.testId,evidenceSha256:reviewed.evidenceId,
  }]}],runtimeObservations:[{
   testId:reviewed.testId,environmentId:reviewed.environmentId,definitionSha256:reviewed.definitionSha256,
   revisionSha256,evidenceId:reviewed.evidenceId,status:reviewed.status,evidence:reviewed,
  }]};
  const offlineOptions={registry:offlineRegistry,requirements:offlineRequirements,runtime:reopened,principal:reader};
  const assess=(submitted=linked,overrides={})=>assessWholeSystemReviewedRuntime(submitted,{...offlineOptions,...overrides});
  const passed=await assess();
  const property=passed.propertyTrace.properties[0];
  assert.equal(property.reviewedRuntime.status,'PASSED');
  assert.deepEqual(property.reviewedRuntime.unresolvedComponents,[]);
  assert.equal(property.evidenceStatus,'DECLARED_CHECKS_REVIEWED');
  assert.deepEqual(passed.unresolvedRequirements,[]);
  assert.equal(passed.wholeSystem,'NOT_ASSURED');assert.equal(passed.productionReady,false);
  assert.equal(passed.executed,false);assert.equal(boots,8);
  for(const invalidPrincipal of [undefined,{...reader,local:true},{...reader,tenantId:'foreign'},
   {...reader,projects:['other-project']},{...reader,permissions:['runs:submit']}]) {
   await assert.rejects(assess(linked,{principal:invalidPrincipal}),/ACCESS_DENIED/);
  }
  await assert.rejects(assess(linked,{formalEvidence:{
   principal:{...reader,tenantId:'foreign'},catalog:{get(){throw Error('must not look up');}},
  }}),/ACCESS_DENIED/);
  // A scoped formal/runtime review must additionally name the exact
  // enrolled journal cycle; no protected receipt may be read without it.
  await assert.rejects(assess(linked,{formalEvidence:{
   catalog:{getForComponent(){throw Error('must not look up');}},
  }}),/requires the registered cycle journal/);
  // Exercise the positive offline path with the actual recovered Python
  // bundle and a separate signed formal catalog fixture (the real Z3
  // implementation-linked qualification is in whole-system-workflow).
  const formalScope={runId:randomUUID(),tenantId:scope.tenantId,solverSha256:hash('bounded-fixture'),
   assurance:{projectId:scope.projectId,componentId:'python',cycleSha256}};
  const model={version:1,id:'bounded-fixture',revisionSha256,requirements:['python-project'],
    variables:['approved'],steps:1,initial:'approved',invariant:'approved',
    actions:[{id:'retain',when:'approved',set:{approved:true}}]};
  const formalReport={status:'BOUNDED_VERIFICATION_PASSED',modelId:model.id,revisionSha256,
    modelSha256:formalDigest(normalizeFormalModel(model)),tool:{librarySha256:formalScope.solverSha256},
    assumptions:['Finite enrolled fixture only']};
  const leftKey=generateKeyPairSync('ed25519'),rightKey=generateKeyPairSync('ed25519');
  const formalWorker=createFormalEvidenceWorker({database:join(root,'formal-worker.sqlite'),privateKey:leftKey.privateKey,
   verifier:{evaluate:async()=>formalReport}});
  const formalReviewer=createFormalEvidenceReviewer({database:join(root,'formal-reviewer.sqlite'),privateKey:rightKey.privateKey,
   workerPublicKey:leftKey.publicKey,verifier:{verify:async(_model,report)=>formalDigest(report)===formalDigest(formalReport)}});
  try{
   const observation=await formalWorker.produce({model,scope:formalScope});
   const bundle=await formalReviewer.review({model,scope:formalScope,observation});
   const evidenceFile=join(root,'offline-formal.json'),catalogPath=join(root,'offline-formal-catalog.json');
   const workerPublicKey=join(root,'offline-formal-worker.pem'),reviewerPublicKey=join(root,'offline-formal-reviewer.pem');
   await Promise.all([
    writeFile(evidenceFile,JSON.stringify(bundle),{mode:0o600}),
    writeFile(workerPublicKey,leftKey.publicKey.export({type:'spki',format:'pem'}),{mode:0o600}),
    writeFile(reviewerPublicKey,rightKey.publicKey.export({type:'spki',format:'pem'}),{mode:0o600}),
   ]);
   await writeFile(catalogPath,JSON.stringify({version:1,entries:[{scope:formalScope,project:scope.projectId,model,evidenceFile,
    workerPublicKey,reviewerPublicKey}]}),{mode:0o600});
   const catalog=await openFormalResultsCatalog({path:catalogPath,workspaceRoot});
   const enrolled=structuredClone(linked);
   enrolled.propertyManifest.properties[0].formalComponentIds=['python'];
   Object.assign(enrolled.components[0],{formalRunId:formalScope.runId,formalEvidenceSha256:formalDigest(bundle)});
   const options={formalEvidence:{catalog},journal:recoverJournal,cycleId};
   const combined=(await assess(enrolled,options)).propertyTrace.properties[0];
   assert.equal(combined.evidenceStatus,'DECLARED_CHECKS_REVIEWED');
   assert.equal(combined.reviewedRuntime.status,'PASSED');
   assert.equal(combined.components[0].status,'MODEL_EVIDENCE_REVIEWED');
   // Corrupt the formal receipt after actual stored Python signatures have
   // been independently verified, not before the preflight catalog read.
   const damagedRuntime={...reopened,async verifyStored(observation,expected){
    assert.equal(await reopened.verifyStored(observation,expected),true);
    await writeFile(evidenceFile,'{}',{mode:0o600});
    return true;
   }};
   const lost=(await assess(enrolled,{...options,runtime:damagedRuntime})).propertyTrace.properties[0];
   assert.equal(lost.reviewedRuntime.status,'PASSED');
   assert.equal(lost.evidenceStatus,'UNRESOLVED');
   assert.equal(lost.components[0].status,'FORMAL_REVALIDATION_FAILED');
   assert.equal(lost.components[0].formalRevalidation.initialStatus,'MODEL_EVIDENCE_REVIEWED');
   assert.equal(lost.components[0].formalRevalidation.currentStatus,'FORMAL_RESULT_UNAVAILABLE');
   await writeFile(evidenceFile,JSON.stringify(bundle),{mode:0o600});
   assert.equal((await assess(enrolled,options)).propertyTrace.properties[0].evidenceStatus,'DECLARED_CHECKS_REVIEWED');
   const unrelated=(await assess(enrolled,{...options,cycleId:'unrelated-cycle'})).propertyTrace.properties[0];
   assert.equal(unrelated.evidenceStatus,'UNRESOLVED');
   assert.equal(unrelated.reviewedRuntime.status,'UNVERIFIED');
   assert.equal(unrelated.components[0].status,'FORMAL_RESULT_UNAVAILABLE');
   assert.equal(boots,8);
  }finally{formalReviewer.close();formalWorker.close();}
  await assert.rejects(assess(linked,{registry:undefined}),/scope mismatch/);
  await assert.rejects(assess(linked,{plan:offlineRegistry.plan(offlineRequirements).plan}),/Ambiguous/);
  await assert.rejects(assess(linked,{registry:{...offlineRegistry,scope:otherScope}}),/scope mismatch/);
  const incomplete=structuredClone(linked);
  incomplete.propertyManifest.properties[0].componentIds.push('unavailable-service');
  const gap=await assess(incomplete);
  assert.equal(gap.propertyTrace.properties[0].reviewedRuntime.status,'PASSED');
  assert.deepEqual(gap.propertyTrace.properties[0].reviewedRuntime.unresolvedComponents,['unavailable-service']);
  assert.equal(gap.propertyTrace.properties[0].evidenceStatus,'UNRESOLVED');
  assert.deepEqual(gap.unresolvedRequirements,[{id:'python-project',status:'UNRESOLVED'}]);
  const forged=structuredClone(linked);
  forged.runtimeObservations[0].evidence.report.worker.body.guestMilliseconds++;
  forged.runtimeObservations[0].evidence.evidenceId=hash(JSON.stringify(forged.runtimeObservations[0].evidence.report));
  forged.runtimeObservations[0].evidenceId=forged.runtimeObservations[0].evidence.evidenceId;
  forged.components[0].runtimeEvidence[0].evidenceSha256=forged.runtimeObservations[0].evidenceId;
  assert.equal((await assess(forged)).propertyTrace.properties[0].reviewedRuntime.status,'UNVERIFIED');
  const wrongDigest=structuredClone(linked);
  wrongDigest.components[0].runtimeEvidence[0].evidenceSha256='f'.repeat(64);
  assert.equal((await assess(wrongDigest)).propertyTrace.properties[0].evidenceStatus,'UNRESOLVED');
  const wrongRevision=structuredClone(linked);
  wrongRevision.runtimeObservations[0].revisionSha256='f'.repeat(64);
  assert.equal((await assess(wrongRevision)).propertyTrace.properties[0].reviewedRuntime.tests[0].reason,'CONTEXT_MISMATCH');
  // A perfectly signed submitted receipt cannot substitute for a missing or
  // altered protected bundle. Restore it without performing another VM run.
  const protectedPath=join(root,'reopened-bundles',restored.job.runId+'.json');
  const originalBundle=await readFile(protectedPath);
  await writeFile(protectedPath,JSON.stringify({...restored.bundle,settlement:{...restored.bundle.settlement,guestMilliseconds:999}}));
  assert.equal((await assess()).propertyTrace.properties[0].reviewedRuntime.status,'UNVERIFIED');
  await writeFile(protectedPath,originalBundle);
  assert.equal((await assess()).propertyTrace.properties[0].reviewedRuntime.status,'PASSED');
  assert.equal(boots,8);
  const bad=structuredClone(restored.bundle);bad.settlement.guestMilliseconds++;
  assert.equal(await reopened.verifyStored(restored.job.result.observation,restored.job,bad),false);
  assert.equal(await reopened.settlementEvidence(restored.job.result.observation,restored.job,bad),null);
  assert.equal(await reopened.recover({...restored.job,runId:randomUUID()}),null);assert.equal(boots,8);
 }finally{recoverJournal.close();}

 const admissionRuntime=await controller.createPythonProjectControllerRuntime({scope,profiles:[remoteProfile],bundleRoot:join(root,'admission-bundles')});
 let interruptNext=false;
 const admissionProfiles=admissionRuntime.profiles.map(p=>({...p,async execute(ctx,signal){const observation=await p.execute(ctx,signal);if(interruptNext){interruptNext=false;throw Error('interrupted after signed meter');}return observation;}}));
 const admissionJournal=new DurableExecution(join(root,'admission.sqlite'),{profiles:admissionProfiles,scope});
 const resources=new ApiResources(join(root,'credits.sqlite'));
 const config={journal:admissionJournal,runtime:admissionRuntime,resources,profiles:[{id:remoteProfile.id,project:scope.projectId,tenantId:scope.tenantId,revisionSha256}],creditMode:true,mayDispatch:async (authority,project)=>authority.tenantId===scope.tenantId&&project===scope.projectId,checkCapacity:()=>true,schedule:()=>{}};
 const customer={...principal,aal2:true};
 assert.throws(()=>createExecutionApi({...config,creditMode:false}),/metered|credits/i);
 assert.throws(()=>createExecutionApi({...config,profiles:[{...config.profiles[0],tenantId:'foreign'}]}),/scope/i);
 const api=createExecutionApi(config);
 try{
  const offers=api.catalog(customer);assert.equal(offers.scope,'REGISTERED_REVIEWED_PYTHON_PROJECT_PROFILES');assert.equal(offers.profiles.length,1);
  const offer=offers.profiles[0];assert.equal(offer.environmentId,'qemu-python-project-v1');assert.equal(offer.memoryMiB,512);assert.equal(offer.childMemoryMiB,256);
  assert.deepEqual(api.catalog({...customer,tenantId:'foreign'}).profiles,[]);
  await assert.rejects(api.submit(customer,scope.projectId,'implicit'),/EXECUTION_PROFILE_REQUIRED/);
  await assert.rejects(api.submit(customer,scope.projectId,'denied',offer.approvalSha256,remoteProfile.id),/ENTITLEMENT_REQUIRED/);
  assert.equal(resources.applyExecutionCreditEvent({id:'entitlement',tenant:scope.tenantId,kind:'ENTITLEMENT',generation:1,expires:Date.now()+900000,spendLimit:maximumGuestMilliseconds*2,simultaneous:1}),true);
  assert.equal(resources.applyExecutionCreditEvent({id:'fixture-credit',tenant:scope.tenantId,kind:'CREDIT',units:maximumGuestMilliseconds*2}),true);
  const submitted=await api.submit(customer,scope.projectId,'approved-python',offer.approvalSha256,remoteProfile.id);
  assert.equal(resources.executionCreditUsage(scope.tenantId).held,maximumGuestMilliseconds);
  await api.pump();const completed=await api.get(customer,submitted.runId);
  assert.equal(completed.state,'VERIFIED');assert.equal(completed.runtimeEvidence.kind,'reviewed-python-project');
  const charged=completed.result.observation.report.meter.workerGuestMilliseconds;
  assert.equal(resources.executionCreditUsage(scope.tenantId).spent,charged);assert.equal(resources.executionCreditUsage(scope.tenantId).held,0);
  assert.equal((await api.submit(customer,scope.projectId,'approved-python',offer.approvalSha256,remoteProfile.id)).runId,submitted.runId);
  await api.pump();assert.equal(resources.executionCreditUsage(scope.tenantId).spent,charged);assert.equal(boots,10);
  assert.equal(await api.get({...customer,tenantId:'foreign'},submitted.runId),null);
  interruptNext=true;
  const other=await api.submit(customer,scope.projectId,'recovery-python',offer.approvalSha256,remoteProfile.id);
  await api.pump();assert.equal(api.paused,true);assert.equal(resources.executionCreditUsage(scope.tenantId).spent,charged);assert.equal(resources.executionCreditUsage(scope.tenantId).held,maximumGuestMilliseconds);assert.equal(boots,12);
  await api.pump();const recovered=await api.get(customer,other.runId);assert.equal(recovered.state,'VERIFIED');
  const recoveredCharge=recovered.result.observation.report.meter.workerGuestMilliseconds;
  assert.equal(resources.executionCreditUsage(scope.tenantId).spent,charged+recoveredCharge);assert.equal(resources.executionCreditUsage(scope.tenantId).held,0);assert.equal(boots,12);
  await api.pump();assert.equal(resources.executionCreditUsage(scope.tenantId).spent,charged+recoveredCharge);

 }finally{await api.stop();admissionJournal.close();resources.close();}

});
