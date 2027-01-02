import assert from 'node:assert/strict';
import test from 'node:test';
import {additionalNativeLanguages,additionalNativeTypeLanguages,registerAdditionalNativeRuntime,observeAdditionalNativeRuntime} from '../src/registered-additional-runtime.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const revisionSha256='a'.repeat(64),wrong='b'.repeat(64);
const enabled=new Set((process.env.TESTLAB_ADDITIONAL_NATIVE_LANGUAGES??'').split(',').filter(Boolean));
test('additional language runner rejects arbitrary inputs and unknown tool selection',async()=>{
 assert.ok([...enabled].every(l=>additionalNativeLanguages.includes(l)));
 const input={language:'fortran',fixtureId:'positive',revisionSha256,expectedToolchainSha256:wrong};
 for(const extra of [{source:'not registered'},{args:['arbitrary']},{binary:'/usr/bin/sh'},{language:'constructor'},{fixtureId:'__proto__'},{revisionSha256:null}]){
  const r=await observeAdditionalNativeRuntime({...input,...extra});assert.equal(r.reason,'UNREGISTERED_INPUT');assert.equal(r.executed,false);
 }
 assert.equal((await observeAdditionalNativeRuntime({...input,signal:AbortSignal.abort()})).reason,'CANCELLED');
 assert.equal((await observeAdditionalNativeRuntime({...input,language:'r',fixtureId:'type-error'})).reason,'UNREGISTERED_INPUT');
 await assert.rejects(registerAdditionalNativeRuntime('constructor'),/Unregistered/);
});
for(const language of additionalNativeLanguages)test('actual '+language+' fixed runtime, replay and wrong oracle',{skip:!enabled.has(language),timeout:240000},async()=>{
 const pin=await registerAdditionalNativeRuntime(language);
 const input={language,fixtureId:'positive',revisionSha256,expectedToolchainSha256:pin.toolchainSha256};
 const a=await observeAdditionalNativeRuntime(input),b=await observeAdditionalNativeRuntime(input);
 const alternate=await observeAdditionalNativeRuntime({...input,fixtureId:'alternate'}),wrongOracle=await observeAdditionalNativeRuntime({...input,fixtureId:'wrong-oracle'});
 const invalid=await observeAdditionalNativeRuntime({...input,fixtureId:'invalid-source'});
 for(const r of [a,b,alternate]){assert.equal(r.status,'FIXTURE_MATCHED',JSON.stringify(r));assert.equal(r.executed,true);assert.equal(r.executedCustomerSource,false);}
 assert.deepEqual(a.scope,b.scope);assert.equal(a.observed,b.observed);assert.equal(a.observed,10);assert.equal(alternate.observed,4);
 // Native build metadata can vary; replay checks the declared behavior,
 // not byte-identical compiled artifacts across different directories.
 assert.equal(wrongOracle.status,'FIXTURE_MISMATCHED',JSON.stringify(wrongOracle));assert.equal(wrongOracle.observed,10);
 assert.equal(wrongOracle.scope.sourceSha256,a.scope.sourceSha256);assert.notEqual(wrongOracle.scope.configurationSha256,a.scope.configurationSha256);
 assert.equal(invalid.status,['r','elixir','erlang'].includes(language)?'SOURCE_REJECTED':'COMPILER_REJECTED',JSON.stringify(invalid));assert.equal(invalid.executed,false);
 if(additionalNativeTypeLanguages.includes(language)){
  const mismatch=await observeAdditionalNativeRuntime({...input,fixtureId:'type-error'});assert.equal(mismatch.status,'COMPILER_REJECTED',JSON.stringify(mismatch));assert.equal(mismatch.executed,false);
 }
 assert.equal((await observeAdditionalNativeRuntime({...input,expectedToolchainSha256:wrong})).reason,'TOOLCHAIN_MISMATCH');
});
test('new language runtime and typed fixture evidence does not upgrade full requirement status',()=>{
 const matrix=languageRequirementTrace();
 for(const language of additionalNativeLanguages){
  const lang=matrix.languages.find(l=>l.id===language);
  for(const id of ['LANG-04','LANG-16','LANG-47',...(additionalNativeTypeLanguages.includes(language)?['LANG-05']:[])]){
   const row=lang.requirements.find(r=>r.id===id);
   assert.equal(row.status,'PARTIALLY_IMPLEMENTED');
   assert.ok(row.evidence.some(e=>e.profileId==='registered-additional-runtime'&&e.qualification==='FIXTURE_QUALIFIED'));
  }
  assert.equal(lang.customerRunStatus,'NOT_EXECUTED');
 }
});
