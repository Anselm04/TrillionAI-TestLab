import assert from 'node:assert/strict';
import test from 'node:test';
import {registerEngineRuntime,observeRegisteredEngineRuntime} from '../src/registered-engine-runtime.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const revisionSha256='a'.repeat(64),wrong='b'.repeat(64);
const base={language:'sql',fixtureId:'positive',revisionSha256,expectedToolchainSha256:wrong};
test('engine profiles cannot receive custom source, schema, resolver, modules or data',async()=>{
 for(const extra of [{source:'DELETE FROM Users'},{schema:'custom'},{rows:[]},{resolver:'custom'},{fixtureId:'constructor'},{language:'__proto__'}]){
  const r=await observeRegisteredEngineRuntime({...base,...extra});assert.equal(r.reason,'UNREGISTERED_INPUT');assert.equal(r.executed,false);
 }
 assert.equal((await observeRegisteredEngineRuntime({...base,signal:AbortSignal.abort()})).reason,'CANCELLED');
});
const expected={typescript:[10,4],webassembly:[10,4],sql:[[{customer:'ann'}],[{customer:'bob'}]],graphql:[{item:{name:'ann'}},{item:{name:'bob'}}]};
for(const language of Object.keys(expected))test('actual '+language+' fixture execution, alternate inputs, rejection and independent wrong oracle',async()=>{
 const pin=await registerEngineRuntime(language),input={language,fixtureId:'positive',revisionSha256,expectedToolchainSha256:pin.toolchainSha256};
 const [positive,replay,alternate,negative,invalid]=await Promise.all([
  observeRegisteredEngineRuntime(input),observeRegisteredEngineRuntime(input),
  ...['alternate','wrong-oracle','invalid-source'].map(fixtureId=>observeRegisteredEngineRuntime({...input,fixtureId}))
 ]);
 assert.equal(positive.status,'FIXTURE_MATCHED',JSON.stringify(positive));assert.deepEqual(positive,replay);
 assert.equal(alternate.status,'FIXTURE_MATCHED',JSON.stringify(alternate));
 assert.deepEqual(positive.observed,expected[language][0]);assert.deepEqual(alternate.observed,expected[language][1]);
 assert.equal(positive.executed,true);assert.equal(positive.executedCustomerSource,false);assert.equal(positive.productionReady,false);
 assert.equal(negative.status,'FIXTURE_MISMATCHED');assert.deepEqual(negative.observed,positive.observed);
 assert.equal(negative.scope.sourceSha256,positive.scope.sourceSha256);assert.equal(negative.scope.fixtureInputSha256,positive.scope.fixtureInputSha256);
 assert.notEqual(negative.scope.oracleSha256,positive.scope.oracleSha256);
 assert.equal(invalid.status,'SOURCE_REJECTED',JSON.stringify(invalid));assert.equal(invalid.executed,false);
 assert.equal((await observeRegisteredEngineRuntime({...input,expectedToolchainSha256:wrong})).reason,'TOOLCHAIN_MISMATCH');
});
test('engine evidence is bounded to fixture execution and records no customer execution',()=>{
 for(const languageId of Object.keys(expected)){
  const {languages}=languageRequirementTrace({languageId});
  for(const id of ['LANG-04','LANG-16','LANG-47']){
   const row=languages[0].requirements.find(r=>r.id===id);
   assert.equal(row.status,'PARTIALLY_IMPLEMENTED');
   assert.ok(row.evidence.some(e=>e.profileId==='registered-engine-runtime'&&e.qualification==='FIXTURE_QUALIFIED'));
  }
  assert.equal(languages[0].customerRunStatus,'NOT_EXECUTED');
 }
});
