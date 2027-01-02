import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign} from 'node:crypto';
import {mkdir,mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {DurableExecution} from '../src/durable-execution.js';
import {adapterGovernancePayload,openLanguageAdapterGovernance} from '../src/language-adapter-governance.js';
import {prepareGovernedSemanticFixture,createGovernedSemanticFixtureProfile,signGovernedSemanticFixtureReplay} from '../src/governed-semantic-fixture-profile.js';
import {createReviewedCapabilityRegistry} from '../src/capability-registry.js';
import {runWholeSystemAssurance} from '../src/whole-system-assurance.js';
const revisionSha256='a'.repeat(64),scope={tenantId:'semantic-cycle-tenant',projectId:'project'};
const principal={local:false,userId:'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',tenantId:scope.tenantId,projects:[scope.projectId],permissions:['runs:read','runs:submit']};
const requirementIds=['native-static-checks'],requirements=[{id:requirementIds[0],title:'Both fixed native semantic checks are independently reviewed'}];
const componentIds=['document','wasm'];
const components=componentIds.map((id,i)=>({id,revisionSha256,language:i===0?'html':'webassembly',executed:false,semanticAnalysis:'NOT_IMPLEMENTED',proof:'NOT_A_PROOF',wholeSystem:'NOT_ASSURED',runStatus:'NOT_EXECUTED'}));
const input={components,catalogSemanticAnalysis:'NOT_IMPLEMENTED',propertyManifest:{revisionSha256,properties:[{id:requirementIds[0],componentIds,assumptions:['Repository-owned native static fixture scope only'],formalComponentIds:[]}]}};
async function setup(t,{revocationDuringReview=false}={}){
 const root=await mkdtemp(join(tmpdir(),'testlab-semantic-cycle-'));t.after(()=>rm(root,{recursive:true,force:true}));
 const workspaceRoot=join(root,'source');await mkdir(workspaceRoot,{mode:0o700});
 const operator=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519');
 const governance=await openLanguageAdapterGovernance({path:join(root,'governance.sqlite'),workspaceRoot,operatorPublicKey:operator.publicKey,reviewerPublicKey:reviewer.publicKey});t.after(()=>governance.close());
 const signed=body=>({body,operatorSignature:sign(null,adapterGovernancePayload(body),operator.privateKey).toString('base64'),reviewerSignature:sign(null,adapterGovernancePayload(body),reviewer.privateKey).toString('base64')});
 const enrollments=await Promise.all(['html','webassembly'].map(languageId=>prepareGovernedSemanticFixture({languageId,revisionSha256,generation:1,scope,reviewerPublicKey:reviewer.publicKey})));
 for(const e of enrollments)governance.apply(signed(e.manifest));
 const revoke=()=>governance.apply(signed({...enrollments[0].manifest,generation:2,state:'REVOKED'}));
 const reviews=[];
 const registrations=enrollments.map((enrollment,index)=>{
  const profile=createGovernedSemanticFixtureProfile({enrollment,governance,reviewerPublicKey:reviewer.publicKey,
   async review(request,signal){
    const result=await signGovernedSemanticFixtureReplay({...request,reviewerPrivateKey:reviewer.privateKey,signal});
    reviews.push(enrollment.manifest.languageId);
    if(revocationDuringReview&&index===1)revoke();
    return result;
   }});
  return {profile,testId:profile.testId,environmentId:profile.environmentId,componentId:componentIds[index],domain:'testing-quality',requirementIds,revisionSha256,scope};
 });
 const registry=createReviewedCapabilityRegistry({revisionSha256,registrations,scope});
 let journal=new DurableExecution(join(root,'runs.sqlite'),{profiles:registry.profiles,scope});
 t.after(()=>journal.close());
 const run=(overrides={})=>runWholeSystemAssurance(input,{registry,requirements,journal,principal,cycleId:'semantic-cycle',checkCapacity:()=>true,...overrides});
 const reopen=()=>{journal.close();journal=new DurableExecution(join(root,'runs.sqlite'),{profiles:registry.profiles,scope});};
 return {run,reviews,revoke,registrations,history:()=>journal.historyPage().entries,reopen};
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
