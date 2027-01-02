import assert from 'node:assert/strict';
import test from 'node:test';
import {managedRuntimeLanguages,managedRuntimeTypeLanguages,registerManagedRuntime,observeManagedRuntime,selectDartSnapshots} from '../src/registered-managed-runtime.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const revisionSha256='a'.repeat(64),wrong='b'.repeat(64);
const enabled=new Set((process.env.TESTLAB_MANAGED_NATIVE_LANGUAGES??'').split(',').filter(Boolean));
test('managed language runner has no source, external path or argv override',async()=>{
 assert.ok([...enabled].every(l=>managedRuntimeLanguages.includes(l)));
 const input={language:'dart',fixtureId:'positive',revisionSha256,expectedToolchainSha256:wrong};
 for(const extra of [{source:'not enrolled'},{args:['x']},{binary:'/usr/bin/sh'},{language:'constructor'},{fixtureId:'__proto__'},{revisionSha256:1}]){
  const r=await observeManagedRuntime({...input,...extra});assert.equal(r.reason,'UNREGISTERED_INPUT');assert.equal(r.executed,false);
 }
 assert.equal((await observeManagedRuntime({...input,signal:AbortSignal.abort()})).reason,'CANCELLED');
 assert.equal((await observeManagedRuntime({...input,language:'powershell',fixtureId:'type-error'})).reason,'UNREGISTERED_INPUT');
 await assert.rejects(registerManagedRuntime('unknown'),/Unregistered/);
});
for(const language of managedRuntimeLanguages)test('actual '+language+' fixed SDK/runtime fixture and negative type/source controls',{skip:!enabled.has(language),timeout:300000},async()=>{
 const pin=await registerManagedRuntime(language);
 const input={language,fixtureId:'positive',revisionSha256,expectedToolchainSha256:pin.toolchainSha256};
 const a=await observeManagedRuntime(input),b=await observeManagedRuntime(input);
 const alt=await observeManagedRuntime({...input,fixtureId:'alternate'}),negative=await observeManagedRuntime({...input,fixtureId:'wrong-oracle'});
 const invalid=await observeManagedRuntime({...input,fixtureId:'invalid-source'});
 for(const r of [a,b,alt]){assert.equal(r.status,'FIXTURE_MATCHED',JSON.stringify(r));assert.equal(r.executed,true);assert.equal(r.executedCustomerSource,false);}
 assert.deepEqual(a,b);assert.equal(a.observed,10);assert.equal(alt.observed,4);
 assert.equal(negative.status,'FIXTURE_MISMATCHED',JSON.stringify(negative));assert.equal(negative.observed,10);
 assert.equal(negative.scope.inputsSha256,a.scope.inputsSha256);assert.notEqual(negative.scope.configurationSha256,a.scope.configurationSha256);
 assert.equal(invalid.status,['scala','csharp'].includes(language)?'COMPILER_REJECTED':'SOURCE_REJECTED',JSON.stringify(invalid));assert.equal(invalid.executed,false);
 if(managedRuntimeTypeLanguages.includes(language)){
  const typed=await observeManagedRuntime({...input,fixtureId:'type-error'});
  assert.equal(typed.status,['scala','csharp'].includes(language)?'COMPILER_REJECTED':'SOURCE_REJECTED',JSON.stringify(typed));
  assert.equal(typed.executed,false);
 }
 assert.equal((await observeManagedRuntime({...input,expectedToolchainSha256:wrong})).reason,'TOOLCHAIN_MISMATCH');
});
test('managed runtime evidence preserves existing scope without universal language qualification',()=>{
 const matrix=languageRequirementTrace();
 for(const language of managedRuntimeLanguages){
  const lang=matrix.languages.find(l=>l.id===language);
  for(const id of ['LANG-04','LANG-16','LANG-47',...(managedRuntimeTypeLanguages.includes(language)?['LANG-05']:[])]){
   const row=lang.requirements.find(r=>r.id===id);
   assert.equal(row.status,'PARTIALLY_IMPLEMENTED');
   assert.ok(row.evidence.some(e=>e.profileId==='registered-managed-runtime'&&e.qualification==='FIXTURE_QUALIFIED'&&e.evidence.runId==='53261377930'));
  }
  assert.equal(lang.customerRunStatus,'NOT_EXECUTED');
 }
});

test('Dart SDK snapshot inventory pins the observed AOT or legacy JIT launcher, never guesses missing files',()=>{
 assert.deepEqual(selectDartSnapshots(['dartdev_aot.dart.snapshot','kernel-service.dart.snapshot','irrelevant']),{names:['dartdev_aot.dart.snapshot','kernel-service.dart.snapshot'],aot:true});
 assert.deepEqual(selectDartSnapshots(['dartdev.dart.snapshot']),{names:['dartdev.dart.snapshot'],aot:false});
 assert.throws(()=>selectDartSnapshots(['kernel-service.dart.snapshot']),/launcher snapshot unavailable/);
 assert.throws(()=>selectDartSnapshots(['../dartdev_aot.dart.snapshot']),/launcher snapshot unavailable/);
});
