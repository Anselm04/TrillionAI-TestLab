import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {mkdir,mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {DurableExecution} from '../src/durable-execution.js';
import {adapterGovernancePayload,openLanguageAdapterGovernance} from '../src/language-adapter-governance.js';
import {prepareGovernedSemanticFixture,createGovernedSemanticFixtureProfile,signGovernedSemanticFixtureReplay} from '../src/governed-semantic-fixture-profile.js';
import {prepareGovernedNativeRuntimeFixture,createGovernedNativeRuntimeFixtureProfile,signGovernedNativeRuntimeReplay} from '../src/governed-native-runtime-fixture.js';
import {createReviewedCapabilityRegistry} from '../src/capability-registry.js';
import {mixedRuntimeReviewModel,mixedRuntimeReviewMutations} from '../src/formal-mixed-runtime-review.js';
import {checkReachability,normalizeFormalModel} from '../src/formal-model.js';
import {checkFormalTransitionWitnesses} from '../src/formal-transition-witnesses.js';
import {createRegisteredFormalVerifier} from '../src/registered-formal-verifier.js';
import {TLC_SHA256} from '../src/tlc-formal-verification.js';
import {runWholeSystemAssurance} from '../src/whole-system-assurance.js';
const revisionSha256='a'.repeat(64),scope={tenantId:'semantic-cycle-tenant',projectId:'project'};
const principal={local:false,userId:'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',tenantId:scope.tenantId,projects:[scope.projectId],permissions:['runs:read','runs:submit']};
const requirementIds=['native-static-checks'],requirements=[{id:requirementIds[0],title:'Both fixed native semantic checks are independently reviewed'}];
const componentIds=['document','wasm'];
const components=componentIds.map((id,i)=>({id,revisionSha256,language:i===0?'html':'webassembly',executed:false,semanticAnalysis:'NOT_IMPLEMENTED',proof:'NOT_A_PROOF',wholeSystem:'NOT_ASSURED',runStatus:'NOT_EXECUTED'}));
const input={components,catalogSemanticAnalysis:'NOT_IMPLEMENTED',propertyManifest:{revisionSha256,properties:[{id:requirementIds[0],componentIds,assumptions:['Repository-owned native static fixture scope only'],formalComponentIds:[]}]}};
async function setup(t,{revocationDuringReview=false,mixedRuntime=false,revision=revisionSha256}={}){
 const revisionSha256=revision, scopedInput={...input,components:input.components.map(c=>({...c,revisionSha256})),propertyManifest:{...input.propertyManifest,revisionSha256}};
 const root=await mkdtemp(join(tmpdir(),'testlab-semantic-cycle-'));t.after(()=>rm(root,{recursive:true,force:true}));
 const workspaceRoot=join(root,'source');await mkdir(workspaceRoot,{mode:0o700});
 const operator=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519');
 const governance=await openLanguageAdapterGovernance({path:join(root,'governance.sqlite'),workspaceRoot,operatorPublicKey:operator.publicKey,reviewerPublicKey:reviewer.publicKey});t.after(()=>governance.close());
 const signed=body=>({body,operatorSignature:sign(null,adapterGovernancePayload(body),operator.privateKey).toString('base64'),reviewerSignature:sign(null,adapterGovernancePayload(body),reviewer.privateKey).toString('base64')});
 const enrollments=await Promise.all(['html','webassembly'].map((languageId,index)=>(mixedRuntime&&index===1?prepareGovernedNativeRuntimeFixture:prepareGovernedSemanticFixture)({languageId,revisionSha256,generation:1,scope,reviewerPublicKey:reviewer.publicKey})));
 for(const e of enrollments)governance.apply(signed(e.manifest));
 const revoke=(index=0)=>governance.apply(signed({...enrollments[index].manifest,generation:2,state:'REVOKED'}));
 const reviews=[];
 const registrations=enrollments.map((enrollment,index)=>{
  const profile=(mixedRuntime&&index===1?createGovernedNativeRuntimeFixtureProfile:createGovernedSemanticFixtureProfile)({enrollment,governance,reviewerPublicKey:reviewer.publicKey,
   async review(request,signal){
    const result=await (mixedRuntime&&index===1?signGovernedNativeRuntimeReplay:signGovernedSemanticFixtureReplay)({...request,reviewerPrivateKey:reviewer.privateKey,signal});
    reviews.push(enrollment.manifest.languageId);
    if(revocationDuringReview&&index===1)revoke();
    return result;
   }});
  return {profile,testId:profile.testId,environmentId:profile.environmentId,componentId:componentIds[index],domain:'testing-quality',requirementIds,revisionSha256,scope};
 });
 const registry=createReviewedCapabilityRegistry({revisionSha256,registrations,scope});
 let journal=new DurableExecution(join(root,'runs.sqlite'),{profiles:registry.profiles,scope});
 t.after(()=>journal.close());
 const run=(overrides={})=>runWholeSystemAssurance(scopedInput,{registry,requirements,journal,principal,cycleId:'semantic-cycle',checkCapacity:()=>true,...overrides});
 const reopen=()=>{journal.close();journal=new DurableExecution(join(root,'runs.sqlite'),{profiles:registry.profiles,scope});};
 return {run,reviews,revoke,registrations,history:()=>journal.historyPage().entries,reopen,isRevoked:index=>governance.assess(enrollments[index].manifest).status==='REVOKED'};
}
test('native static semantic fixture profiles join a project-scoped whole-system cycle without customer execution or duplicate work',async t=>{
 const f=await setup(t);
 const first=await f.run({maxTests:1});assert.equal(first.propertyTrace.properties[0].evidenceStatus,'UNRESOLVED');assert.deepEqual(f.reviews,['html']);
 f.reopen();const result=await f.run();
 assert.equal(result.propertyTrace.properties[0].evidenceStatus,'DECLARED_CHECKS_REVIEWED');
 assert.equal(result.wholeSystem,'NOT_ASSURED');assert.equal(result.productionReady,false);assert.equal(result.executed,false);
 assert.equal(result.execution.attempts,1);assert.deepEqual(f.reviews,['html','webassembly']);
 const checks=result.propertyTrace.properties[0].reviewedRuntime.tests;
 assert.equal(checks.length,2);
 assert.ok(checks.every(c=>c.status==='PASSED'&&c.evidence.evidenceKind==='STATIC_NATIVE_SEMANTIC_FIXTURE'&&c.evidence.executedCustomerSource===false));
 assert.equal(f.history().length,2);
 const resumed=await f.run();assert.equal(resumed.execution.attempts,0);assert.equal(f.history().length,2);
 f.revoke();const retired=await f.run();assert.equal(retired.propertyTrace.properties[0].evidenceStatus,'UNRESOLVED');
 assert.equal(retired.execution.attempts,0);assert.equal(f.history().length,2);
 assert.equal(retired.propertyTrace.properties[0].reviewedRuntime.tests.find(c=>c.componentId==='document').status,'UNVERIFIED');
});
test('revocation during second component review also withholds the first newly collected receipt',async t=>{
 const f=await setup(t,{revocationDuringReview:true});const result=await f.run();
 assert.deepEqual(f.reviews,['html','webassembly']);assert.equal(f.history().length,2);
 assert.equal(result.propertyTrace.properties[0].evidenceStatus,'UNRESOLVED');
 const checks=result.propertyTrace.properties[0].reviewedRuntime.tests;
 assert.equal(checks.find(c=>c.componentId==='document').status,'UNVERIFIED');
 assert.equal(checks.find(c=>c.componentId==='wasm').status,'PASSED');
});
test('fixed native test/environment identities cannot be relabelled by registry or cross-project caller',async t=>{
 const f=await setup(t),[first]=f.registrations;
 assert.throws(()=>createReviewedCapabilityRegistry({revisionSha256,scope,registrations:[{...first,testId:'foreign-test'}]}),/enrollment/);
 assert.throws(()=>createReviewedCapabilityRegistry({revisionSha256,scope,registrations:[{...first,environmentId:'foreign-env'}]}),/enrollment/);
 await assert.rejects(f.run({principal:{...principal,projects:['another-project']}}),error=>error.code==='ACCESS_DENIED'||error.status===403);
 assert.equal(f.history().length,0);assert.equal(f.reviews.length,0);
});

test('mixed static and Wasm runtime whole-system evidence composes, survives reopen and retires on either revocation',async t=>{
 const f=await setup(t,{mixedRuntime:true});
 const first=await f.run({maxTests:1});assert.equal(first.propertyTrace.properties[0].evidenceStatus,'UNRESOLVED');
 f.reopen();const result=await f.run();const property=result.propertyTrace.properties[0];assert.equal(property.evidenceStatus,'DECLARED_CHECKS_REVIEWED');
 assert.deepEqual(property.reviewedRuntime.tests.map(x=>[x.status,x.evidence.evidenceKind]),[['PASSED','STATIC_NATIVE_SEMANTIC_FIXTURE'],['PASSED','TRUSTED_WASM_HOST_FIXTURE']]);
 assert.equal(result.productionReady,false);assert.equal(result.wholeSystem,'NOT_ASSURED');
 assert.equal((await f.run()).execution.attempts,0);f.revoke(1);
 const retired=await f.run();assert.equal(retired.propertyTrace.properties[0].evidenceStatus,'UNRESOLVED');assert.equal(retired.execution.attempts,0);assert.equal(f.history().length,2);
});
test('revocation during mixed Wasm native runtime review cannot qualify an earlier static component',async t=>{
 const f=await setup(t,{mixedRuntime:true,revocationDuringReview:true});const r=await f.run();const property=r.propertyTrace.properties[0];
 assert.equal(property.evidenceStatus,'UNRESOLVED');assert.deepEqual(property.reviewedRuntime.tests.map(x=>x.status),['UNVERIFIED','PASSED']);assert.equal(f.history().length,2);
});

const hash=v=>createHash('sha256').update(v).digest('hex');
const sourceRevision=hash(JSON.stringify(['formal-mixed-runtime-review.js','governed-native-runtime-fixture.js','governed-semantic-fixture-profile.js','whole-system-assurance.js','journal-coordinator.js','durable-execution.js'].map(p=>[p,hash(readFileSync(new URL('../src/'+p,import.meta.url)))])));
const projectionDigest=hash(readFileSync(new URL(import.meta.url)));
function projection(t){return {id:'mixed-runtime-whole-system-sqlite',definitionSha256:projectionDigest,maxTransitions:64,async observe({trace,action,revisionSha256:revision}){
 assert.equal(revision,sourceRevision);const f=await setup(t,{mixedRuntime:true,revision:sourceRevision});
 const state=async()=>{const history=f.history();assert.ok(history.length<=2&&history.every(j=>j.state==='VERIFIED'&&j.integrity===true));const result=await f.run({checkCapacity:()=>history.length===2});assert.equal(result.execution.attempts,0);return {first:history.length>=1,second:history.length===2,revokedFirst:f.isRevoked(0),revokedSecond:f.isRevoked(1),qualified:result.propertyTrace.properties[0].evidenceStatus==='DECLARED_CHECKS_REVIEWED'};};
 async function apply(id){const n=f.history().length;
  if(id==='first'){if(n!==0)return false;await f.run({maxTests:1});return true;}
  if(id==='second'){if(n!==1)return false;await f.run();return true;}
  if(id==='revokeFirst'||id==='revokeSecond'){if(n!==2)return false;f.revoke(id==='revokeFirst'?0:1);return true;}
  if(id==='reopen'){f.reopen();return true;}throw Error('Unknown transition');
 }
 assert.deepEqual(await state(),trace[0].state);
 for(const step of trace.slice(1)){assert.equal(await apply(step.action),true);f.reopen();assert.deepEqual(await state(),step.state);}
 const before=await state(),enabled=await apply(action);f.reopen();return {before,enabled,state:await state()};
}};}
test('finite mixed static/runtime composition model matches actual whole-system durable transitions', {timeout:300000}, async t=>{
 const model=normalizeFormalModel(mixedRuntimeReviewModel(sourceRevision)),p=projection(t);
 const result=await checkFormalTransitionWitnesses(model,p);assert.equal(result.checked?.status,'FIXED_POINT',JSON.stringify(result));assert.equal(result.implementation.transitionsChecked,30);
 for(const mutation of mixedRuntimeReviewMutations){const faulty=normalizeFormalModel(mixedRuntimeReviewModel(sourceRevision,mutation));assert.equal(checkReachability(faulty).status,'COUNTEREXAMPLE');assert.equal((await checkFormalTransitionWitnesses(faulty,p)).reason,'IMPLEMENTATION_TRANSITION_MISMATCH');}
});
for(const config of [
 {kind:'z3',library:process.env.TESTLAB_Z3_LIBRARY,librarySha256:process.env.TESTLAB_Z3_SHA256,version:process.env.TESTLAB_Z3_VERSION},
 {kind:'tlc',library:process.env.TESTLAB_TLC_LIBRARY,java:process.env.TESTLAB_TLC_JAVA,librarySha256:TLC_SHA256,version:'1.7.4'}
]) test(config.kind+' checks mixed static/runtime whole-system composition and refutes faulty policies',{skip:!config.library},async()=>{
 const verifier=createRegisteredFormalVerifier(config);assert.equal((await verifier.evaluate(mixedRuntimeReviewModel(sourceRevision))).status,'PROVEN_WITHIN_STATED_ASSUMPTIONS');
 for(const mutation of mixedRuntimeReviewMutations)assert.equal((await verifier.evaluate(mixedRuntimeReviewModel(sourceRevision,mutation))).status,'DISPROVEN_WITH_COUNTEREXAMPLE');
});
