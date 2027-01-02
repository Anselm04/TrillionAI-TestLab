import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign} from 'node:crypto';
import {spawn} from 'node:child_process';
import {mkdir,mkdtemp,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {DurableExecution} from '../src/durable-execution.js';
import {adapterGovernancePayload,openLanguageAdapterGovernance} from '../src/language-adapter-governance.js';
import {prepareGovernedNativeRuntimeFixture,createGovernedNativeRuntimeFixtureProfile} from '../src/governed-native-runtime-fixture.js';
import {createReviewedCapabilityRegistry} from '../src/capability-registry.js';
import {runWholeSystemAssurance} from '../src/whole-system-assurance.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const env=process.env,enabled={webassembly:true,protobuf:env.TESTLAB_PROTO_CROSS_NATIVE==='1'||env.TESTLAB_PROTOC_BIN,python:env.TESTLAB_PYTHON_FFI_BIN||env.TESTLAB_SYSTEMS_COMPILERS==='1',dart:env.TESTLAB_DART_BIN,csharp:env.TESTLAB_DOTNET_BIN,java:env.TESTLAB_JAVA_BIN||env.TESTLAB_SYSTEMS_COMPILERS==='1'};
const operator=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519'),revisionSha256='a'.repeat(64),scope={tenantId:'native-review-tenant',projectId:'native-review-project'};
const signed=body=>({body,operatorSignature:sign(null,adapterGovernancePayload(body),operator.privateKey).toString('base64'),reviewerSignature:sign(null,adapterGovernancePayload(body),reviewer.privateKey).toString('base64')});
const worker=fileURLToPath(new URL('../tools/review-fixed-native-runtime.mjs',import.meta.url));
function independent(config,request,signal){return new Promise((resolve,reject)=>{
 const child=spawn(process.execPath,[worker,config],{stdio:['pipe','pipe','pipe'],signal,timeout:300000});let out='',err='';
 child.stdout.on('data',x=>{out+=x;if(out.length>64000)child.kill();});child.stderr.on('data',x=>{err+=x;if(err.length>8192)child.kill();});
 child.on('error',reject);child.stdin.on('error',reject);child.on('close',code=>{if(code!==0)reject(Error(err));else try{resolve(JSON.parse(out));}catch(e){reject(e);}});
 child.stdin.end(JSON.stringify(request));
});}
async function setup(t,languageId,suiteId){
 const root=await mkdtemp(join(tmpdir(),'testlab-native-runtime-review-'));t.after(()=>rm(root,{recursive:true,force:true}));
 const workspaceRoot=join(root,'submitted');await mkdir(workspaceRoot,{mode:0o700});
 const governance=await openLanguageAdapterGovernance({path:join(root,'governance.sqlite'),workspaceRoot,operatorPublicKey:operator.publicKey,reviewerPublicKey:reviewer.publicKey});t.after(()=>governance.close());
 const enrollment=await prepareGovernedNativeRuntimeFixture({languageId,revisionSha256,generation:1,scope,reviewerPublicKey:reviewer.publicKey,...(suiteId?{suiteId}:{})});
 const config=join(root,'reviewer.json');await writeFile(config,JSON.stringify({enrollment,privateKeyPem:reviewer.privateKey.export({type:'pkcs8',format:'pem'})}),{mode:0o600});
 const review=({context,activeManifestSha256,collectorArtifactDigests},signal)=>independent(config,{context,activeManifestSha256,...(collectorArtifactDigests?{collectorArtifactDigests}:{})},signal);
 const profile=overrides=>createGovernedNativeRuntimeFixtureProfile({enrollment,governance,reviewerPublicKey:reviewer.publicKey,review,...overrides});
 return {governance,enrollment,profile,config,path:join(root,'journal.sqlite')};
}
for(const languageId of Object.keys(enabled))test('actual trusted '+languageId+' ABI and resource controls independently replay in separate signed reviewer and durable journal',{skip:!enabled[languageId],timeout:450000},async t=>{
 const f=await setup(t,languageId),p=f.profile(),options={profiles:[p],scope};
 let journal=new DurableExecution(f.path,options);
 try{
  // A current signed manifest is required even for repository-owned fixed controls.
  const before=journal.submit({profileId:p.id,revisionSha256});
  assert.equal((await journal.runNext({expectedRunId:before.runId,checkCapacity:()=>true})).state,'BLOCKED');
  f.governance.apply(signed(f.enrollment.manifest));
  const run=journal.submit({profileId:p.id,revisionSha256});
  const result=await journal.runNext({expectedRunId:run.runId,checkCapacity:()=>true});
  assert.equal(result.state,'VERIFIED',JSON.stringify(result));const o=result.result.observation;
  assert.equal(o.status,'PASSED');if(languageId==='webassembly')assert.equal(o.evidenceKind,'TRUSTED_WASM_HOST_FIXTURE');assert.equal(o.reports.length,languageId==='webassembly'?6:languageId==='protobuf'?5:languageId==='java'?9:10);assert.equal(o.executedTrustedFixture,true);assert.equal(o.executedCustomerSource,false);
  assert.ok(o.reports.every(x=>x.expectedStatus===x.result.status));
  journal.close();journal=new DurableExecution(f.path,options);
  assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:o}),true);
  const changed=structuredClone(o);changed.receipt.signature='A'.repeat(86)+'==';
  assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:changed}),false);
  f.governance.apply(signed({...f.enrollment.manifest,generation:2,state:'REVOKED'}));
  assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:o}),false);
 }finally{journal.close();}
});
test('governed signed native runtime observations attach to exact project-scoped whole-system checks',{skip:!enabled.python,timeout:450000},async t=>{
 const f=await setup(t,'python'),p=f.profile();f.governance.apply(signed(f.enrollment.manifest));
 const requirementIds=['native-component-contract'],requirements=[{id:requirementIds[0],title:'Fixed native component contract'}],componentId='python-ffi';
 const registry=createReviewedCapabilityRegistry({revisionSha256,scope,registrations:[{profile:p,testId:p.testId,environmentId:p.environmentId,componentId,domain:'testing-quality',requirementIds,revisionSha256,scope}]});
 const journal=new DurableExecution(f.path,{profiles:registry.profiles,scope});
 const input={catalogSemanticAnalysis:'NOT_IMPLEMENTED',components:[{id:componentId,revisionSha256,executed:false,semanticAnalysis:'NOT_IMPLEMENTED',proof:'NOT_A_PROOF',wholeSystem:'NOT_ASSURED',runStatus:'NOT_EXECUTED'}],propertyManifest:{revisionSha256,properties:[{id:requirementIds[0],componentIds:[componentId],formalComponentIds:[],assumptions:['Fixed local synthetic C interface']}]}};
 const principal={local:false,userId:'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',tenantId:scope.tenantId,projects:[scope.projectId],permissions:['runs:read','runs:submit']};
 const run=()=>runWholeSystemAssurance(input,{registry,requirements,journal,principal,cycleId:'native-runtime-cycle',checkCapacity:()=>true});
 try{
  const actual=await run();const prop=actual.propertyTrace.properties[0];assert.equal(prop.evidenceStatus,'DECLARED_CHECKS_REVIEWED');assert.equal(actual.wholeSystem,'NOT_ASSURED');
  const evidence=prop.reviewedRuntime.tests[0].evidence;assert.equal(evidence.evidenceKind,'TRUSTED_NATIVE_ABI_RESOURCE_FIXTURE');assert.equal(evidence.executedTrustedFixture,true);assert.equal(evidence.executedCustomerSource,false);
  const again=await run();assert.equal(again.execution.attempts,0);assert.equal(journal.historyPage().entries.length,1);
  f.governance.apply(signed({...f.enrollment.manifest,generation:2,state:'REVOKED'}));
  const retired=await run();assert.equal(retired.propertyTrace.properties[0].evidenceStatus,'UNRESOLVED');assert.equal(retired.execution.attempts,0);
 }finally{journal.close();}
});
test('runtime resource evidence attaches only to exact scoped language criteria',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){
  const e=row.evidence.find(p=>['registered-cross-runtime-native-resource','registered-native-jni-resource'].includes(p.profileId));
  assert.equal(Boolean(e),['c','python','dart','csharp','java'].includes(l.id)&&['LANG-10','LANG-16','LANG-21'].includes(row.id));if(e)assert.equal(row.status,'PARTIALLY_IMPLEMENTED');
 }
});

const dependencyEnabled={javascript:true,typescript:true,python:true,java:env.TESTLAB_JAVA_BIN,go:env.TESTLAB_GO_DEPENDENCY_BIN};
const dependencyClients={...dependencyEnabled,csharp:env.TESTLAB_DOTNET_BIN,php:env.TESTLAB_PHP_STATIC_BIN,c:env.TESTLAB_C_BINDINGS_NATIVE||env.TESTLAB_SYSTEMS_COMPILERS,cpp:env.TESTLAB_C_BINDINGS_NATIVE||env.TESTLAB_SYSTEMS_COMPILERS};
for(const languageId of Object.keys(dependencyClients))test('actual trusted '+languageId+' local dependency faults independently replay and retain signed evidence',{skip:!dependencyClients[languageId],timeout:450000},async t=>{
 const f=await setup(t,languageId,'local-dependency'),p=f.profile();f.governance.apply(signed(f.enrollment.manifest));const journal=new DurableExecution(f.path,{profiles:[p],scope});
 try{
  const run=journal.submit({profileId:p.id,revisionSha256});const actual=await journal.runNext({expectedRunId:run.runId,checkCapacity:()=>true});
  assert.equal(actual.state,'VERIFIED',JSON.stringify(actual));const o=actual.result.observation;assert.equal(o.status,'PASSED');assert.equal(o.evidenceKind,'TRUSTED_LOCAL_DEPENDENCY_FIXTURE');assert.equal(o.executedCustomerSource,false);
  const reports=o.reports[0].result.reports;assert.equal(reports.length,8);assert.ok(reports.every(r=>r.matched&&r.requests===1&&r.unexpected===0));
  assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:o}),true);
  f.governance.apply(signed({...f.enrollment.manifest,generation:2,state:'REVOKED'}));assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:o}),false);
 }finally{journal.close();}
});
test('local dependency fixture joins a scoped whole-system property with no customer execution',async t=>{
 const f=await setup(t,'javascript','local-dependency'),p=f.profile();f.governance.apply(signed(f.enrollment.manifest));
 const requirementIds=['dependency-contract'],requirements=[{id:requirementIds[0],title:'Fixed local response contract'}],componentId='local-dependency';
 const registry=createReviewedCapabilityRegistry({revisionSha256,scope,registrations:[{profile:p,testId:p.testId,environmentId:p.environmentId,componentId,domain:'testing-quality',requirementIds,revisionSha256,scope}]});
 const journal=new DurableExecution(f.path,{profiles:registry.profiles,scope});
 const input={catalogSemanticAnalysis:'NOT_IMPLEMENTED',components:[{id:componentId,revisionSha256,executed:false,semanticAnalysis:'NOT_IMPLEMENTED',proof:'NOT_A_PROOF',wholeSystem:'NOT_ASSURED',runStatus:'NOT_EXECUTED'}],propertyManifest:{revisionSha256,properties:[{id:requirementIds[0],componentIds:[componentId],formalComponentIds:[],assumptions:['Fixed local loopback responses']}]}};const principal={local:false,userId:'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',tenantId:scope.tenantId,projects:[scope.projectId],permissions:['runs:read','runs:submit']};
 const run=()=>runWholeSystemAssurance(input,{registry,requirements,journal,principal,cycleId:'fixed-local-provider',checkCapacity:()=>true});
 try{const actual=await run(),property=actual.propertyTrace.properties[0];assert.equal(property.evidenceStatus,'DECLARED_CHECKS_REVIEWED');const e=property.reviewedRuntime.tests[0].evidence;assert.equal(e.evidenceKind,'TRUSTED_LOCAL_DEPENDENCY_FIXTURE');assert.equal(e.executedTrustedFixture,true);assert.equal(e.executedCustomerSource,false);assert.equal(actual.wholeSystem,'NOT_ASSURED');
 assert.equal((await run()).execution.attempts,0);f.governance.apply(signed({...f.enrollment.manifest,generation:2,state:'REVOKED'}));assert.equal((await run()).propertyTrace.properties[0].evidenceStatus,'UNRESOLVED');
 }finally{journal.close();}
});

test('local dependency environment evidence stays within nine participating native languages',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){const e=row.evidence.find(x=>x.profileId==='registered-fixed-dependency-simulation');assert.equal(Boolean(e),['javascript','typescript','python','java','go','csharp','php','c','cpp'].includes(l.id)&&['LANG-16','LANG-40'].includes(row.id));if(e)assert.equal(row.status,'PARTIALLY_IMPLEMENTED');}
});

test('actual trusted JS/CPython sensitive packet flow independently replays and retains signed evidence',{skip:!env.TESTLAB_PYTHON_SCALAR_BIN,timeout:120000},async t=>{
 const f=await setup(t,'javascript','cross-language-flow'),p=f.profile();f.governance.apply(signed(f.enrollment.manifest));const journal=new DurableExecution(f.path,{profiles:[p],scope});
 try{const run=journal.submit({profileId:p.id,revisionSha256});const r=await journal.runNext({expectedRunId:run.runId,checkCapacity:()=>true});assert.equal(r.state,'VERIFIED',JSON.stringify(r));const o=r.result.observation;
  assert.equal(o.status,'PASSED');assert.equal(o.evidenceKind,'TRUSTED_CROSS_LANGUAGE_FLOW_FIXTURE');assert.equal(o.executedCustomerSource,false);assert.deepEqual(o.reports.map(x=>x.result.boundary.classification),['LEAK','AUTHORIZED','PUBLIC']);
  assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:o}),true);f.governance.apply(signed({...f.enrollment.manifest,generation:2,state:'REVOKED'}));assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:o}),false);
 }finally{journal.close();}
});

const numericalEnabled={javascript:true,typescript:true,python:true,java:env.TESTLAB_JAVA_BIN,go:env.TESTLAB_GO_DEPENDENCY_BIN,dart:env.TESTLAB_DART_BIN,csharp:env.TESTLAB_DOTNET_BIN,c:env.TESTLAB_SYSTEMS_COMPILERS==='1'||env.TESTLAB_OBJC_CLANG_BIN,cpp:env.TESTLAB_SYSTEMS_COMPILERS==='1'||env.TESTLAB_OBJC_CLANG_BIN};
for(const languageId of Object.keys(numericalEnabled))test('actual trusted '+languageId+' numeric oracle independently replays and retains signed evidence',{skip:!numericalEnabled[languageId],timeout:450000},async t=>{
 const f=await setup(t,languageId,'numerical-contract'),p=f.profile();f.governance.apply(signed(f.enrollment.manifest));const journal=new DurableExecution(f.path,{profiles:[p],scope});
 try{const run=journal.submit({profileId:p.id,revisionSha256});const r=await journal.runNext({expectedRunId:run.runId,checkCapacity:()=>true});assert.equal(r.state,'VERIFIED',JSON.stringify(r));const o=r.result.observation;
  assert.equal(o.status,'PASSED');assert.equal(o.evidenceKind,'TRUSTED_NATIVE_NUMERICAL_FIXTURE');assert.equal(o.executedCustomerSource,false);assert.equal(o.reports[0].result.records.length,11);
  assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:o}),true);f.governance.apply(signed({...f.enrollment.manifest,generation:2,state:'REVOKED'}));assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:o}),false);
 }finally{journal.close();}
});

const translationEnabled={c:env.TESTLAB_C_BINDINGS_NATIVE||env.TESTLAB_SYSTEMS_COMPILERS,cpp:env.TESTLAB_C_BINDINGS_NATIVE||env.TESTLAB_SYSTEMS_COMPILERS,go:env.TESTLAB_GO_DEPENDENCY_BIN,python:env.TESTLAB_PYTHON_SCALAR_BIN};
for(const languageId of Object.keys(translationEnabled))test('actual trusted '+languageId+' translation independently replays exact finite-domain artifacts',{skip:!translationEnabled[languageId],timeout:450000},async t=>{
 const f=await setup(t,languageId,'translation-validation'),p=f.profile();f.governance.apply(signed(f.enrollment.manifest));const journal=new DurableExecution(f.path,{profiles:[p],scope});
 try{const run=journal.submit({profileId:p.id,revisionSha256});const r=await journal.runNext({expectedRunId:run.runId,checkCapacity:()=>true});assert.equal(r.state,'VERIFIED',JSON.stringify(r));const o=r.result.observation;
  assert.equal(o.status,'PASSED');assert.equal(o.evidenceKind,'TRUSTED_NATIVE_TRANSLATION_FIXTURE');assert.equal(o.executedCustomerSource,false);assert.deepEqual(o.reports[0].result.variants.map(v=>v.mismatchCount),[0,0,1]);
  assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:o}),true);f.governance.apply(signed({...f.enrollment.manifest,generation:2,state:'REVOKED'}));assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:o}),false);
 }finally{journal.close();}
});

test('translation evidence is limited to enrolled native compilers and scoped criteria',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){const e=row.evidence.find(x=>x.profileId==='registered-fixed-native-translation-validation');assert.equal(Boolean(e),['c','cpp','go','python'].includes(l.id)&&(['LANG-16','LANG-45'].includes(row.id)||l.id==='python'&&row.id==='LANG-24'));if(e)assert.equal(row.status,'PARTIALLY_IMPLEMENTED');}
});

test('mixed independently reviewed numeric and native translation components cannot mask a revoked component',{skip:!translationEnabled.c,timeout:240000},async t=>{
 const numeric=await setup(t,'javascript','numerical-contract'),translation=await setup(t,'c','translation-validation');
 const profiles=[numeric.profile(),translation.profile()],components=['numerical','translation'];
 numeric.governance.apply(signed(numeric.enrollment.manifest));translation.governance.apply(signed(translation.enrollment.manifest));
 const requirementIds=['mixed-numeric-translation'],requirements=[{id:requirementIds[0],title:'Finite numerical correctness and translation agreement'}];
 const registry=createReviewedCapabilityRegistry({revisionSha256,scope,registrations:profiles.map((profile,i)=>({profile,testId:profile.testId,environmentId:profile.environmentId,componentId:components[i],domain:'testing-quality',requirementIds,revisionSha256,scope}))});
 const journal=new DurableExecution(numeric.path,{profiles:registry.profiles,scope});
 const input={catalogSemanticAnalysis:'NOT_IMPLEMENTED',components:components.map(id=>({id,revisionSha256,executed:false,semanticAnalysis:'NOT_IMPLEMENTED',proof:'NOT_A_PROOF',wholeSystem:'NOT_ASSURED',runStatus:'NOT_EXECUTED'})),propertyManifest:{revisionSha256,properties:[{id:requirementIds[0],componentIds:components,formalComponentIds:[],assumptions:['Fixed finite native fixture domains only'] }]}};
 const principal={local:false,userId:'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',tenantId:scope.tenantId,projects:[scope.projectId],permissions:['runs:read','runs:submit']};
 const run=()=>runWholeSystemAssurance(input,{registry,requirements,journal,principal,cycleId:'mixed-native-numeric-translation',checkCapacity:()=>true});
 try{
  const first=await run(),property=first.propertyTrace.properties[0];assert.equal(property.evidenceStatus,'DECLARED_CHECKS_REVIEWED');assert.equal(first.wholeSystem,'NOT_ASSURED');
  const evidence=property.reviewedRuntime.tests.map(x=>x.evidence);
  assert.deepEqual(evidence.map(e=>e.evidenceKind).sort(),['TRUSTED_NATIVE_NUMERICAL_FIXTURE','TRUSTED_NATIVE_TRANSLATION_FIXTURE']);assert.ok(evidence.every(e=>e.executedTrustedFixture===true&&e.executedCustomerSource===false));
  assert.equal((await run()).execution.attempts,0);
  translation.governance.apply(signed({...translation.enrollment.manifest,generation:2,state:'REVOKED'}));
  const revoked=await run();assert.equal(revoked.propertyTrace.properties[0].evidenceStatus,'UNRESOLVED');assert.equal(revoked.execution.attempts,0);
 }finally{journal.close();}
});

test('actual trusted TypeScript generated code and origins independently recompile and retain signed evidence',{timeout:180000},async t=>{
 const f=await setup(t,'typescript','generated-typescript'),p=f.profile();f.governance.apply(signed(f.enrollment.manifest));const journal=new DurableExecution(f.path,{profiles:[p],scope});
 try{
  const run=journal.submit({profileId:p.id,revisionSha256});const result=await journal.runNext({expectedRunId:run.runId,checkCapacity:()=>true});assert.equal(result.state,'VERIFIED',JSON.stringify(result));const o=result.result.observation;
  assert.equal(o.evidenceKind,'TRUSTED_GENERATED_TYPESCRIPT_FIXTURE');assert.equal(o.executedCustomerSource,false);assert.equal(o.reports[0].result.targets.length,2);
  assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:o}),true);
  f.governance.apply(signed({...f.enrollment.manifest,generation:2,state:'REVOKED'}));assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:o}),false);
 }finally{journal.close();}
});
test('generated TypeScript source map attribution does not claim any other language or requirement',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){const e=row.evidence.find(x=>x.profileId==='registered-fixed-generated-typescript');assert.equal(Boolean(e),l.id==='typescript'&&['LANG-16','LANG-23','LANG-24','LANG-45'].includes(row.id)||l.id==='javascript'&&row.id==='LANG-23');if(e)assert.equal(row.status,'PARTIALLY_IMPLEMENTED');}
});

for(const languageId of ['c','cpp'])test('actual trusted '+languageId+' macro origin independently preprocesses, compiles and executes exact artifacts',{skip:!translationEnabled[languageId],timeout:180000},async t=>{
 const f=await setup(t,languageId,'native-macro-origin'),p=f.profile();f.governance.apply(signed(f.enrollment.manifest));const journal=new DurableExecution(f.path,{profiles:[p],scope});
 try{
  const run=journal.submit({profileId:p.id,revisionSha256});const result=await journal.runNext({expectedRunId:run.runId,checkCapacity:()=>true});assert.equal(result.state,'VERIFIED',JSON.stringify(result));const o=result.result.observation;
  assert.equal(o.evidenceKind,'TRUSTED_NATIVE_MACRO_FIXTURE');assert.equal(o.executedCustomerSource,false);assert.equal(o.reports[0].result.variants.length,2);
  assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:o}),true);
  f.governance.apply(signed({...f.enrollment.manifest,generation:2,state:'REVOKED'}));assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:o}),false);
 }finally{journal.close();}
});
test('native macro attribution is scoped to the two actual preprocessors',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){const e=row.evidence.find(x=>x.profileId==='registered-fixed-native-macro-origin');assert.equal(Boolean(e),['c','cpp'].includes(l.id)&&['LANG-16','LANG-23'].includes(row.id));if(e)assert.equal(row.status,'PARTIALLY_IMPLEMENTED');}
});

for(const languageId of ['verilog','systemverilog','vhdl'])test('actual trusted '+languageId+' HDL cycle deadline traces independently reproduce and retain both artifact lists',{skip:!(languageId==='vhdl'?env.TESTLAB_GHDL_BIN:env.TESTLAB_IVERILOG_BIN)&&!env.TESTLAB_ADDITIONAL_NATIVE_LANGUAGES?.split(',').includes(languageId),timeout:180000},async t=>{
 const f=await setup(t,languageId,'hdl-timing'),p=f.profile(),journal=new DurableExecution(f.path,{profiles:[p],scope});
 try{
  f.governance.apply(signed(f.enrollment.manifest));const run=journal.submit({profileId:p.id,revisionSha256});
  const r=await journal.runNext({expectedRunId:run.runId,checkCapacity:()=>true});assert.equal(r.state,'VERIFIED',JSON.stringify(r));const o=r.result.observation;
  assert.equal(o.evidenceKind,'TRUSTED_HDL_TIMING_TRACE_FIXTURE');assert.equal(o.status,'PASSED');assert.equal(o.executedCustomerSource,false);
  assert.equal(o.receipt.body.comparisonScope,'EXACT_CYCLE_TRACE_ONLY');assert.equal(o.receipt.body.artifactByteReproducibility,'NOT_CLAIMED');
  assert.deepEqual(o.receipt.body.collectorArtifactDigests,o.reports[0].result.variants.map(v=>v.artifactSha256));assert.equal(o.receipt.body.reviewerArtifactDigests.length,2);
  assert.deepEqual(o.reports[0].result.variants.map(v=>v.missedDeadlines),[0,2]);assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:o}),true);
  const changed=structuredClone(o);changed.reports[0].result.variants[0].artifactSha256='b'.repeat(64);
  const context={runId:o.runId,profileId:o.profileId,definitionSha256:o.definitionSha256,revisionSha256:o.revisionSha256};
  assert.equal(await p.verify(changed,context),false);
  f.governance.apply(signed({...f.enrollment.manifest,generation:2,state:'REVOKED'}));assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:o}),false);
 }finally{journal.close();}
});

test('actual trusted Verilog HDL cycle deadline whole-system check remains scoped and retires revoked trace evidence',{skip:!env.TESTLAB_IVERILOG_BIN&&!env.TESTLAB_ADDITIONAL_NATIVE_LANGUAGES?.split(',').includes('verilog'),timeout:180000},async t=>{
 const f=await setup(t,'verilog','hdl-timing'),p=f.profile();f.governance.apply(signed(f.enrollment.manifest));
 const requirementIds=['hdl-cycle-deadline'],requirements=[{id:requirementIds[0],title:'Fixed simulation cycle deadline'}],componentId='hdl-fixture';
 const registry=createReviewedCapabilityRegistry({revisionSha256,scope,registrations:[{profile:p,testId:p.testId,environmentId:p.environmentId,componentId,domain:'testing-quality',requirementIds,revisionSha256,scope}]});
 const journal=new DurableExecution(f.path,{profiles:registry.profiles,scope});
 const input={catalogSemanticAnalysis:'NOT_IMPLEMENTED',components:[{id:componentId,revisionSha256,executed:false,semanticAnalysis:'NOT_IMPLEMENTED',proof:'NOT_A_PROOF',wholeSystem:'NOT_ASSURED',runStatus:'NOT_EXECUTED'}],propertyManifest:{revisionSha256,properties:[{id:requirementIds[0],componentIds:[componentId],formalComponentIds:[],assumptions:['Fixed HDL simulated cycle deadline only'] }]}};
 const principal={local:false,userId:'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',tenantId:scope.tenantId,projects:[scope.projectId],permissions:['runs:read','runs:submit']};
 const run=()=>runWholeSystemAssurance(input,{registry,requirements,journal,principal,cycleId:'hdl-timing-trace-cycle',checkCapacity:()=>true});
 try{
  const report=await run(),property=report.propertyTrace.properties[0];assert.equal(property.evidenceStatus,'DECLARED_CHECKS_REVIEWED');assert.equal(report.wholeSystem,'NOT_ASSURED');
  assert.equal(property.reviewedRuntime.tests[0].evidence.evidenceKind,'TRUSTED_HDL_TIMING_TRACE_FIXTURE');assert.equal(property.reviewedRuntime.tests[0].evidence.executedCustomerSource,false);
  f.governance.apply(signed({...f.enrollment.manifest,generation:2,state:'REVOKED'}));assert.equal((await run()).propertyTrace.properties[0].evidenceStatus,'UNRESOLVED');
 }finally{journal.close();}
});

const concurrencyEnabled={javascript:true,python:true,java:env.TESTLAB_JAVA_BIN,go:env.TESTLAB_GO_DEPENDENCY_BIN,c:env.TESTLAB_C_BINDINGS_NATIVE||env.TESTLAB_SYSTEMS_COMPILERS,cpp:env.TESTLAB_C_BINDINGS_NATIVE||env.TESTLAB_SYSTEMS_COMPILERS};
test('concurrency test enrollment matches actual native concurrency toolchains',async()=>{const {nativeConcurrencyLanguages}=await import('../src/fixed-native-concurrency.js');assert.deepEqual(Object.keys(concurrencyEnabled).sort(),[...nativeConcurrencyLanguages].sort());});
for(const languageId of Object.keys(concurrencyEnabled))test('actual trusted '+languageId+' concurrency independently replays guarded and lost-update controls',{skip:!concurrencyEnabled[languageId],timeout:240000},async t=>{
 const f=await setup(t,languageId,'native-concurrency'),p=f.profile(),journal=new DurableExecution(f.path,{profiles:[p],scope});
 try{
  f.governance.apply(signed(f.enrollment.manifest));const run=journal.submit({profileId:p.id,revisionSha256});
  const r=await journal.runNext({expectedRunId:run.runId,checkCapacity:()=>true});assert.equal(r.state,'VERIFIED',JSON.stringify(r));const o=r.result.observation;
  assert.equal(o.status,'PASSED');assert.equal(o.evidenceKind,'TRUSTED_NATIVE_CONCURRENCY_FIXTURE');assert.equal(o.executedCustomerSource,false);
  assert.deepEqual(o.reports[0].result.records.map(v=>v.lostUpdates),[0,1]);assert.equal(o.reports[0].result.nativeDataRaceDetector,'NOT_RUN');
  assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:o}),true);
  f.governance.apply(signed({...f.enrollment.manifest,generation:2,state:'REVOKED'}));assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:o}),false);
 }finally{journal.close();}
});

test('actual trusted Go race detector independently reproduces the native diagnostic and exact instrumented binary',{skip:!env.TESTLAB_GO_DEPENDENCY_BIN,timeout:360000},async t=>{
 const f=await setup(t,'go','go-race'),p=f.profile(),journal=new DurableExecution(f.path,{profiles:[p],scope});
 try{
  f.governance.apply(signed(f.enrollment.manifest));const run=journal.submit({profileId:p.id,revisionSha256});
  const r=await journal.runNext({expectedRunId:run.runId,checkCapacity:()=>true});assert.equal(r.state,'VERIFIED',JSON.stringify(r));const o=r.result.observation;
  assert.equal(o.status,'PASSED');assert.equal(o.evidenceKind,'TRUSTED_GO_RACE_FIXTURE');assert.equal(o.executedCustomerSource,false);
  assert.deepEqual(o.reports[0].result.records.map(v=>[v.mode,v.raceDetected,v.exitCode]),[['safe',false,0],['race',true,66]]);
  assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:o}),true);
  f.governance.apply(signed({...f.enrollment.manifest,generation:2,state:'REVOKED'}));assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:o}),false);
 }finally{journal.close();}
});

for(const languageId of ['javascript','typescript','python','c','cpp','go','java'])test('actual trusted '+languageId+' native coverage-guided mutation independently reproduces complete cases and coverage',{skip:languageId==='java'&&!env.TESTLAB_JAVA_BIN||languageId==='go'&&!env.TESTLAB_GO_DEPENDENCY_BIN||['c','cpp'].includes(languageId)&&env.TESTLAB_C_BINDINGS_NATIVE!=='1'&&env.TESTLAB_SYSTEMS_COMPILERS!=='1',timeout:240000},async t=>{
 const f=await setup(t,languageId,'native-coverage-fuzz'),p=f.profile(),journal=new DurableExecution(f.path,{profiles:[p],scope});
 try{
  f.governance.apply(signed(f.enrollment.manifest));const run=journal.submit({profileId:p.id,revisionSha256});
  const r=await journal.runNext({expectedRunId:run.runId,checkCapacity:()=>true});assert.equal(r.state,'VERIFIED',JSON.stringify(r));const o=r.result.observation;
  assert.equal(o.status,'PASSED');assert.equal(o.evidenceKind,'TRUSTED_NATIVE_COVERAGE_FUZZ_FIXTURE');assert.equal(o.executedCustomerSource,false);
  assert.ok(o.reports[0].result.campaigns.every(c=>c.mismatch===0&&c.mutated>=50));assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:o}),true);
  f.governance.apply(signed({...f.enrollment.manifest,generation:2,state:'REVOKED'}));assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:o}),false);
 }finally{journal.close();}
});

test('native coverage-guided fixture evidence is limited to seven registered languages and requirements',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){
  const e=row.evidence.find(x=>x.profileId==='registered-fixed-native-coverage-fuzz');
  assert.equal(Boolean(e),['javascript','typescript','python','c','cpp','go','java'].includes(l.id)&&['LANG-31','LANG-32','LANG-47'].includes(row.id));
  if(e)assert.equal(row.status,'PARTIALLY_IMPLEMENTED');
 }
});

test('actual trusted native coverage-guided mutation remains scoped in whole-system evidence and revocation',{timeout:120000},async t=>{
 const f=await setup(t,'javascript','native-coverage-fuzz'),p=f.profile();f.governance.apply(signed(f.enrollment.manifest));
 const requirementIds=['native-coverage-guided'],requirements=[{id:requirementIds[0],title:'Fixed generated mutation evidence'}],componentId='native-fuzz';
 const registry=createReviewedCapabilityRegistry({revisionSha256,scope,registrations:[{profile:p,testId:p.testId,environmentId:p.environmentId,componentId,domain:'testing-quality',requirementIds,revisionSha256,scope}]});
 const journal=new DurableExecution(f.path,{profiles:registry.profiles,scope});
 const input={catalogSemanticAnalysis:'NOT_IMPLEMENTED',components:[{id:componentId,revisionSha256,executed:false,semanticAnalysis:'NOT_IMPLEMENTED',proof:'NOT_A_PROOF',wholeSystem:'NOT_ASSURED',runStatus:'NOT_EXECUTED'}],propertyManifest:{revisionSha256,properties:[{id:requirementIds[0],componentIds:[componentId],formalComponentIds:[],assumptions:['Fixed native data parser and bounded generated inputs only']}]}};
 const principal={local:false,userId:'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',tenantId:scope.tenantId,projects:[scope.projectId],permissions:['runs:read','runs:submit']};
 const run=()=>runWholeSystemAssurance(input,{registry,requirements,journal,principal,cycleId:'native-fuzz-cycle',checkCapacity:()=>true});
 try{
  const report=await run(),property=report.propertyTrace.properties[0];assert.equal(property.evidenceStatus,'DECLARED_CHECKS_REVIEWED');assert.equal(report.wholeSystem,'NOT_ASSURED');
  assert.equal(property.reviewedRuntime.tests[0].evidence.evidenceKind,'TRUSTED_NATIVE_COVERAGE_FUZZ_FIXTURE');
  assert.equal(property.reviewedRuntime.tests[0].evidence.executedCustomerSource,false);assert.equal(property.reviewedRuntime.tests[0].evidence.executedTrustedFixture,true);
  f.governance.apply(signed({...f.enrollment.manifest,generation:2,state:'REVOKED'}));
  assert.equal((await run()).propertyTrace.properties[0].evidenceStatus,'UNRESOLVED');
 }finally{journal.close();}
});

test('actual trusted four-language integer pipeline replays exact native transport and independently signed model witnesses',{skip:!env.TESTLAB_GO_DEPENDENCY_BIN||!(env.TESTLAB_GO_INTERVAL_WORKER||env.TESTLAB_GO_SYNTAX)||!env.TESTLAB_PYTHON_SCALAR_BIN||!env.TESTLAB_Z3_LIBRARY,timeout:240000},async t=>{
 const f=await setup(t,'javascript','integer-pipeline-runtime'),p=f.profile(),journal=new DurableExecution(f.path,{profiles:[p],scope});
 try{
  f.governance.apply(signed(f.enrollment.manifest));const run=journal.submit({profileId:p.id,revisionSha256});const r=await journal.runNext({expectedRunId:run.runId,checkCapacity:()=>true});
  assert.equal(r.state,'VERIFIED',JSON.stringify(r));const o=r.result.observation;assert.equal(o.status,'PASSED');assert.equal(o.evidenceKind,'TRUSTED_INTEGER_PIPELINE_RUNTIME_FIXTURE');assert.equal(o.executedCustomerSource,false);
  assert.deepEqual(o.reports[0].result.records.map(v=>v.mismatches),[0,4]);assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:o}),true);
  f.governance.apply(signed({...f.enrollment.manifest,generation:2,state:'REVOKED'}));assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:o}),false);
 }finally{journal.close();}
});

test('actual trusted native systems pipeline independently signs C/C++/Java/Rust transport and carries scoped whole-system evidence',{skip:!env.TESTLAB_OBJC_CLANG_BIN||!env.TESTLAB_JAVA_BIN||!env.TESTLAB_RUSTC||!env.TESTLAB_Z3_LIBRARY,timeout:300000},async t=>{
 const f=await setup(t,'c','native-systems-pipeline'),p=f.profile();f.governance.apply(signed(f.enrollment.manifest));
 const id='native-systems-transport',componentId='systems-chain',requirements=[{id,title:'Fixed native systems chain'}],registry=createReviewedCapabilityRegistry({revisionSha256,scope,registrations:[{profile:p,testId:p.testId,environmentId:p.environmentId,componentId,domain:'testing-quality',requirementIds:[id],revisionSha256,scope}]});
 const opts={profiles:registry.profiles,scope};let journal=new DurableExecution(f.path,opts);
 const input={catalogSemanticAnalysis:'NOT_IMPLEMENTED',components:[{id:componentId,revisionSha256,executed:false,semanticAnalysis:'NOT_IMPLEMENTED',proof:'NOT_A_PROOF',wholeSystem:'NOT_ASSURED',runStatus:'NOT_EXECUTED'}],propertyManifest:{revisionSha256,properties:[{id,componentIds:[componentId],formalComponentIds:[],assumptions:['Fixed native signed integer transport only']}]}};
 const principal={local:false,userId:'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',tenantId:scope.tenantId,projects:[scope.projectId],permissions:['runs:read','runs:submit']};
 const run=()=>runWholeSystemAssurance(input,{registry,requirements,journal,principal,cycleId:'native-systems-chain-cycle',checkCapacity:()=>true});
 try{
  const r=await run(),property=r.propertyTrace.properties[0];assert.equal(property.evidenceStatus,'DECLARED_CHECKS_REVIEWED',JSON.stringify(r));assert.equal(r.wholeSystem,'NOT_ASSURED');
  assert.equal(property.reviewedRuntime.tests[0].evidence.evidenceKind,'TRUSTED_INTEGER_PIPELINE_RUNTIME_FIXTURE');
  assert.equal(property.reviewedRuntime.tests[0].evidence.executedCustomerSource,false);
  assert.equal(property.reviewedRuntime.tests[0].evidence.executedTrustedFixture,true);
  journal.close();journal=new DurableExecution(f.path,opts);
  assert.equal((await run()).execution.attempts,0);
  f.governance.apply(signed({...f.enrollment.manifest,generation:2,state:'REVOKED'}));
  assert.equal((await run()).propertyTrace.properties[0].evidenceStatus,'UNRESOLVED');
 }finally{journal.close();}
});

test('actual fixed script integer pipeline persists independent evidence and refuses revoked scope',{skip:!env.TESTLAB_PHP_STATIC_BIN||!env.TESTLAB_RUBY_STATIC_BIN||!env.TESTLAB_LUAC_STATIC_BIN||!env.TESTLAB_LUA_RUNTIME_BIN||!env.TESTLAB_Z3_LIBRARY,timeout:180000},async t=>{
 const f=await setup(t,'php','script-integer-pipeline'),p=f.profile(),journal=new DurableExecution(f.path,{profiles:[p],scope});
 try{
  f.governance.apply(signed(f.enrollment.manifest));const run=journal.submit({profileId:p.id,revisionSha256});const r=await journal.runNext({expectedRunId:run.runId,checkCapacity:()=>true});
  assert.equal(r.state,'VERIFIED',JSON.stringify(r));const o=r.result.observation;assert.equal(o.status,'PASSED');assert.equal(o.evidenceKind,'TRUSTED_INTEGER_PIPELINE_RUNTIME_FIXTURE');assert.equal(o.executedCustomerSource,false);
  assert.deepEqual(o.reports[0].result.records.map(v=>v.mismatches),[0,4]);assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:o}),true);
  f.governance.apply(signed({...f.enrollment.manifest,generation:2,state:'REVOKED'}));assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:o}),false);
 }finally{journal.close();}
});

test('actual trusted script integer pipeline independently signs PHP/Ruby/Lua transport and carries scoped whole-system evidence',{skip:!env.TESTLAB_PHP_STATIC_BIN||!env.TESTLAB_RUBY_STATIC_BIN||!env.TESTLAB_LUAC_STATIC_BIN||!env.TESTLAB_LUA_RUNTIME_BIN||!env.TESTLAB_Z3_LIBRARY,timeout:300000},async t=>{
 const f=await setup(t,'php','script-integer-pipeline'),p=f.profile();f.governance.apply(signed(f.enrollment.manifest));
 const id='script-integer-transport',componentId='script-chain',requirements=[{id,title:'Fixed native script chain'}],registry=createReviewedCapabilityRegistry({revisionSha256,scope,registrations:[{profile:p,testId:p.testId,environmentId:p.environmentId,componentId,domain:'testing-quality',requirementIds:[id],revisionSha256,scope}]});
 const opts={profiles:registry.profiles,scope};let journal=new DurableExecution(f.path,opts);
 const input={catalogSemanticAnalysis:'NOT_IMPLEMENTED',components:[{id:componentId,revisionSha256,executed:false,semanticAnalysis:'NOT_IMPLEMENTED',proof:'NOT_A_PROOF',wholeSystem:'NOT_ASSURED',runStatus:'NOT_EXECUTED'}],propertyManifest:{revisionSha256,properties:[{id,componentIds:[componentId],formalComponentIds:[],assumptions:['Fixed native signed integer transport only']}]}};
 const principal={local:false,userId:'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',tenantId:scope.tenantId,projects:[scope.projectId],permissions:['runs:read','runs:submit']};
 const run=()=>runWholeSystemAssurance(input,{registry,requirements,journal,principal,cycleId:'native-script-chain-cycle',checkCapacity:()=>true});
 try{
  const r=await run(),property=r.propertyTrace.properties[0];assert.equal(property.evidenceStatus,'DECLARED_CHECKS_REVIEWED',JSON.stringify(r));assert.equal(r.wholeSystem,'NOT_ASSURED');
  assert.equal(property.reviewedRuntime.tests[0].evidence.evidenceKind,'TRUSTED_INTEGER_PIPELINE_RUNTIME_FIXTURE');
  assert.equal(property.reviewedRuntime.tests[0].evidence.executedCustomerSource,false);
  assert.equal(property.reviewedRuntime.tests[0].evidence.executedTrustedFixture,true);
  journal.close();journal=new DurableExecution(f.path,opts);
  assert.equal((await run()).execution.attempts,0);
  f.governance.apply(signed({...f.enrollment.manifest,generation:2,state:'REVOKED'}));
  assert.equal((await run()).propertyTrace.properties[0].evidenceStatus,'UNRESOLVED');
 }finally{journal.close();}
});

test('actual trusted Go-Python privacy boundary independently reproduces signed classifications and revokes stale custody',{skip:!(env.TESTLAB_GO_PRIVACY_WORKER||env.TESTLAB_GO_SYNTAX)||!env.TESTLAB_GO_DEPENDENCY_BIN||!env.TESTLAB_PYTHON_SCALAR_BIN,timeout:300000},async t=>{
 const f=await setup(t,'go','go-python-privacy-boundary'),p=f.profile(),journal=new DurableExecution(f.path,{profiles:[p],scope});
 try{
  f.governance.apply(signed(f.enrollment.manifest));const run=journal.submit({profileId:p.id,revisionSha256});const r=await journal.runNext({expectedRunId:run.runId,checkCapacity:()=>true});
  assert.equal(r.state,'VERIFIED',JSON.stringify(r));const o=r.result.observation;assert.equal(o.status,'PASSED');assert.equal(o.evidenceKind,'TRUSTED_CROSS_LANGUAGE_FLOW_FIXTURE');assert.equal(o.executedCustomerSource,false);
  assert.deepEqual(o.reports[0].result.records.map(v=>v.classification),['LEAK','AUTHORIZED','PUBLIC','PUBLIC']);assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:o}),true);
  f.governance.apply(signed({...f.enrollment.manifest,generation:2,state:'REVOKED'}));assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:o}),false);
 }finally{journal.close();}
});

for(const languageId of ['c','cpp','go','java','javascript','typescript','dart','csharp'])test('actual trusted '+languageId+' native runtime protocol trace independently reproduces fixed resource controls',{skip:!(['javascript','typescript'].includes(languageId)?true:languageId==='dart'?env.TESTLAB_DART_BIN:languageId==='csharp'?env.TESTLAB_DOTNET_BIN:languageId==='go'?env.TESTLAB_GO_DEPENDENCY_BIN:languageId==='java'?env.TESTLAB_JAVA_BIN:env.TESTLAB_C_BINDINGS_NATIVE||env.TESTLAB_SYSTEMS_COMPILERS),timeout:180000},async t=>{
 const f=await setup(t,languageId,'native-runtime-protocol'),p=f.profile(),journal=new DurableExecution(f.path,{profiles:[p],scope});
 try{
  f.governance.apply(signed(f.enrollment.manifest));const run=journal.submit({profileId:p.id,revisionSha256});
  const r=await journal.runNext({expectedRunId:run.runId,checkCapacity:()=>true});assert.equal(r.state,'VERIFIED',JSON.stringify(r));const o=r.result.observation;
  assert.equal(o.status,'PASSED');assert.equal(o.evidenceKind,'TRUSTED_NATIVE_RUNTIME_PROTOCOL_FIXTURE');assert.equal(o.executedCustomerSource,false);
  assert.equal(o.reports[0].result.records.at(-1).monitorStatus,'REJECTED');assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:o}),true);
  f.governance.apply(signed({...f.enrollment.manifest,generation:2,state:'REVOKED'}));assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:o}),false);
 }finally{journal.close();}
});

for(const languageId of ['c','cpp','python','go','java','javascript','typescript','dart','csharp'])test('actual trusted '+languageId+' native virtual deadline trace independently reproduces fixed artifacts',{skip:!(['javascript','typescript'].includes(languageId)?true:languageId==='dart'?env.TESTLAB_DART_BIN:languageId==='csharp'?env.TESTLAB_DOTNET_BIN:languageId==='python'?env.TESTLAB_PYTHON_SCALAR_BIN:languageId==='go'?env.TESTLAB_GO_DEPENDENCY_BIN:languageId==='java'?env.TESTLAB_JAVA_BIN:env.TESTLAB_OBJC_CLANG_BIN),timeout:240000},async t=>{
 const f=await setup(t,languageId,'native-deadline'),p=f.profile(),journal=new DurableExecution(f.path,{profiles:[p],scope});
 try{
  f.governance.apply(signed(f.enrollment.manifest));const run=journal.submit({profileId:p.id,revisionSha256});
  const r=await journal.runNext({expectedRunId:run.runId,checkCapacity:()=>true});assert.equal(r.state,'VERIFIED',JSON.stringify(r));const o=r.result.observation;
  assert.equal(o.status,'PASSED');assert.equal(o.evidenceKind,'TRUSTED_NATIVE_DEADLINE_TRACE_FIXTURE');assert.equal(o.executedCustomerSource,false);
  assert.deepEqual(o.reports[0].result.records.map(v=>v.missedDeadlines),[0,2]);assert.ok(o.reports[0].result.records.every(v=>v.armObjectExecuted===false));
  assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:o}),true);
  f.governance.apply(signed({...f.enrollment.manifest,generation:2,state:'REVOKED'}));assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:o}),false);
 }finally{journal.close();}
});

test('actual trusted Java JIT translation independently reproduces interpreted and compiled domain results',{skip:!env.TESTLAB_JAVA_BIN,timeout:240000},async t=>{
 const f=await setup(t,'java','java-jit-translation'),p=f.profile(),journal=new DurableExecution(f.path,{profiles:[p],scope});
 try{
  f.governance.apply(signed(f.enrollment.manifest));const run=journal.submit({profileId:p.id,revisionSha256});
  const r=await journal.runNext({expectedRunId:run.runId,checkCapacity:()=>true});assert.equal(r.state,'VERIFIED',JSON.stringify(r));const o=r.result.observation;
  assert.equal(o.status,'PASSED');assert.equal(o.evidenceKind,'TRUSTED_JAVA_JIT_FIXTURE');assert.equal(o.executedCustomerSource,false);
  assert.deepEqual(o.reports[0].result.variants.map(v=>v.mismatchCount),[0,0,1]);assert.ok(o.reports[0].result.variants[1].jitLevel4Confirmed);
  assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:o}),true);
  f.governance.apply(signed({...f.enrollment.manifest,generation:2,state:'REVOKED'}));assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:o}),false);
 }finally{journal.close();}
});

test('actual trusted V8 JIT translation independently reproduces jitless and TurboFan domain results',{timeout:120000},async t=>{
 const f=await setup(t,'javascript','v8-jit-translation'),p=f.profile(),journal=new DurableExecution(f.path,{profiles:[p],scope});
 try{
  f.governance.apply(signed(f.enrollment.manifest));const run=journal.submit({profileId:p.id,revisionSha256});
  const r=await journal.runNext({expectedRunId:run.runId,checkCapacity:()=>true});assert.equal(r.state,'VERIFIED',JSON.stringify(r));const o=r.result.observation;
  assert.equal(o.status,'PASSED');assert.equal(o.evidenceKind,'TRUSTED_V8_JIT_FIXTURE');assert.equal(o.executedCustomerSource,false);
  assert.deepEqual(o.reports[0].result.variants.map(v=>v.mismatchCount),[0,0,1]);assert.ok(o.reports[0].result.variants[1].turboFanConfirmed);
  assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:o}),true);
  f.governance.apply(signed({...f.enrollment.manifest,generation:2,state:'REVOKED'}));assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:o}),false);
 }finally{journal.close();}
});
