import assert from 'node:assert/strict';
import test from 'node:test';
import {specializedRuntimeLanguages,specializedTypeLanguages,registerSpecializedRuntime,observeSpecializedRuntime} from '../src/registered-specialized-runtime.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const revisionSha256='a'.repeat(64),wrong='b'.repeat(64);
const enabled=new Set((process.env.TESTLAB_SPECIALIZED_LANGUAGES??'').split(',').filter(Boolean));
test('specialized runtime must be enrolled and cannot receive arbitrary sources or tools',async()=>{
 assert.ok([...enabled].every(l=>specializedRuntimeLanguages.includes(l)));
 const input={language:'zig',fixtureId:'positive',revisionSha256,expectedToolchainSha256:wrong};
 for(const extra of [{source:'not approved'},{binary:'/usr/bin/sh'},{args:['user']},{language:'constructor'},{fixtureId:'__proto__'},{revisionSha256:null}]){
  const r=await observeSpecializedRuntime({...input,...extra});assert.equal(r.reason,'UNREGISTERED_INPUT');assert.equal(r.executed,false);
 }
 assert.equal((await observeSpecializedRuntime({...input,signal:AbortSignal.abort()})).reason,'CANCELLED');
 assert.equal((await observeSpecializedRuntime({...input,language:'julia',fixtureId:'type-error'})).reason,'UNREGISTERED_INPUT');
 await assert.rejects(registerSpecializedRuntime('unknown'),/Unregistered/);
});
for(const language of specializedRuntimeLanguages)test('actual '+language+' scalar native or compatibility runtime fixture',{skip:!enabled.has(language),timeout:360000},async()=>{
 const pin=await registerSpecializedRuntime(language);
 const input={language,fixtureId:'positive',revisionSha256,expectedToolchainSha256:pin.toolchainSha256};
 const a=await observeSpecializedRuntime(input),b=await observeSpecializedRuntime(input);
 const alt=await observeSpecializedRuntime({...input,fixtureId:'alternate'}),negative=await observeSpecializedRuntime({...input,fixtureId:'wrong-oracle'});
 const invalid=await observeSpecializedRuntime({...input,fixtureId:'invalid-source'});
 for(const r of [a,b,alt]){assert.equal(r.status,'FIXTURE_MATCHED',JSON.stringify(r));assert.equal(r.executed,true);assert.equal(r.executedCustomerSource,false);}
 assert.equal(a.observed,10);assert.equal(b.observed,10);assert.equal(alt.observed,4);assert.deepEqual(a.scope,b.scope);
 assert.equal(negative.status,'FIXTURE_MISMATCHED',JSON.stringify(negative));assert.equal(negative.observed,10);assert.equal(negative.expected,11);
 assert.equal(negative.scope.sourceSha256,a.scope.sourceSha256);assert.notEqual(negative.scope.configurationSha256,a.scope.configurationSha256);
 assert.equal(invalid.status,['julia','matlab'].includes(language)?'SOURCE_REJECTED':'COMPILER_REJECTED',JSON.stringify(invalid));assert.equal(invalid.executed,false);
 if(specializedTypeLanguages.includes(language)){
  const typed=await observeSpecializedRuntime({...input,fixtureId:'type-error'});assert.equal(typed.status,'COMPILER_REJECTED',JSON.stringify(typed));
 }
 if(language==='matlab')assert.ok(a.limitations.some(x=>x.includes('not proprietary MATLAB')));
 assert.equal((await observeSpecializedRuntime({...input,expectedToolchainSha256:wrong})).reason,'TOOLCHAIN_MISMATCH');
});
test('specialized fixture evidence labels compatibility and keeps all customer language runs unexecuted',()=>{
 const matrix=languageRequirementTrace();
 for(const language of specializedRuntimeLanguages){
  const row=matrix.languages.find(l=>l.id===language);
  for(const id of ['LANG-04','LANG-16','LANG-47',...(specializedTypeLanguages.includes(language)?['LANG-05']:[])]){
   const item=row.requirements.find(r=>r.id===id);
   assert.equal(item.status,'PARTIALLY_IMPLEMENTED');
   const evidence=item.evidence.find(e=>e.profileId==='registered-specialized-runtime');
   assert.equal(evidence?.qualification,'FIXTURE_QUALIFIED');assert.equal(evidence.evidence.runId,'53261482194');
   if(language==='matlab')assert.match(item.scope,/Octave/);
  }
  assert.equal(row.customerRunStatus,'NOT_EXECUTED');
 }
});
