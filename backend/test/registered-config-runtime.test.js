import assert from 'node:assert/strict';
import test from 'node:test';
import {configRuntimeLanguages,configTypeLanguages,registerConfigRuntime,observeConfigRuntime} from '../src/registered-config-runtime.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const revisionSha256='a'.repeat(64),wrong='b'.repeat(64);
const enabled=new Set(['yaml',...(process.env.TESTLAB_CONFIG_LANGUAGES??'').split(',').filter(Boolean)]);
test('fixed configuration and VM fixtures reject unregistered source, commands and cancellation',async()=>{
 const input={language:'yaml',fixtureId:'positive',revisionSha256,expectedToolchainSha256:wrong};
 for(const extra of [{source:'untrusted'},{binary:'/usr/bin/sh'},{language:'constructor'},{fixtureId:'__proto__'},{revisionSha256:null}]){
  const r=await observeConfigRuntime({...input,...extra});assert.equal(r.reason,'UNREGISTERED_INPUT');assert.equal(r.executed,false);
 }
 assert.equal((await observeConfigRuntime({...input,signal:AbortSignal.abort()})).reason,'CANCELLED');
 await assert.rejects(registerConfigRuntime('unknown'),/Unregistered/);
 assert.ok([...enabled].every(l=>configRuntimeLanguages.includes(l)));
});
for(const language of configRuntimeLanguages)test('actual fixed '+language+' interpretation or simulated execution',{skip:!enabled.has(language),timeout:360000},async()=>{
 const pin=await registerConfigRuntime(language),input={language,fixtureId:'positive',revisionSha256,expectedToolchainSha256:pin.toolchainSha256};
 const a=await observeConfigRuntime(input),b=await observeConfigRuntime(input);
 const alt=await observeConfigRuntime({...input,fixtureId:'alternate'}),negative=await observeConfigRuntime({...input,fixtureId:'wrong-oracle'});
 for(const r of [a,b,alt]){assert.equal(r.status,'FIXTURE_MATCHED',JSON.stringify(r));assert.equal(r.executedCustomerSource,false);assert.equal(r.deploymentAuthorized,false);}
 assert.equal(a.observed,10);assert.equal(b.observed,10);assert.equal(alt.observed,4);assert.deepEqual(a.scope,b.scope);
 assert.equal(negative.status,'FIXTURE_MISMATCHED',JSON.stringify(negative));assert.equal(negative.observed,10);assert.equal(negative.expected,11);
 assert.equal(negative.scope.sourceSha256,a.scope.sourceSha256);assert.notEqual(negative.scope.configurationSha256,a.scope.configurationSha256);
 const invalid=await observeConfigRuntime({...input,fixtureId:'invalid-source'});
 assert.equal(invalid.status,'SOURCE_REJECTED',JSON.stringify(invalid));assert.equal(invalid.executed,false);
 if(configTypeLanguages.includes(language)){
  const typed=await observeConfigRuntime({...input,fixtureId:'type-error'});assert.equal(typed.status,'SOURCE_REJECTED',JSON.stringify(typed));
 }
 assert.equal((await observeConfigRuntime({...input,expectedToolchainSha256:wrong})).reason,'TOOLCHAIN_MISMATCH');
 if(language==='terraform')assert.equal(a.applied,false);
 if(language==='dockerfile'){assert.equal(a.containerStarted,false);assert.equal(a.cleanupConfirmed,true);}
 if(['solidity','vyper'].includes(language))assert.equal(a.realChainUsed,false);
});
test('configuration interpretation does not qualify arbitrary customer execution',()=>{
 const matrix=languageRequirementTrace();
 for(const language of configRuntimeLanguages){
  const row=matrix.languages.find(l=>l.id===language);
  for(const id of ['LANG-04','LANG-16','LANG-47',...(configTypeLanguages.includes(language)?['LANG-05']:[])]){
   const item=row.requirements.find(r=>r.id===id);
   assert.equal(item.status,'PARTIALLY_IMPLEMENTED');
   assert.ok(item.evidence.some(e=>e.profileId==='registered-config-runtime'&&e.qualification==='FIXTURE_QUALIFIED'&&e.evidence.runId==='53262293275'));
  }
  assert.equal(row.customerRunStatus,'NOT_EXECUTED');
 }
});
