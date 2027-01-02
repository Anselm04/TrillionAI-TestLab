import {test} from 'node:test';
import assert from 'node:assert/strict';
import {registerWasmHostContract,observeWasmHostContract} from '../src/wasm-host-contract.js';
const rev='d'.repeat(64);
test('actual fixed Wasm JS host boundary handles typed numeric calls, memory, traps and link rejection',async()=>{
 const t=await registerWasmHostContract(),input={revisionSha256:rev,expectedToolchainSha256:t.toolchainSha256};
 const statuses={compatible:'HOST_CONTRACT_MATCHED','missing-import':'HOST_LINK_REJECTED','wrong-import-kind':'HOST_LINK_REJECTED','wrong-oracle':'HOST_CONTRACT_MISMATCH','host-exception':'HOST_EXCEPTION_PROPAGATED','out-of-bounds':'HOST_MEMORY_TRAP'};
 for(const [fixtureId,status] of Object.entries(statuses)){
  const result=await observeWasmHostContract({...input,fixtureId});assert.equal(result.status,status,JSON.stringify(result));
  assert.equal(result.executedCustomerSource,false);assert.equal(result.productionReady,false);
  assert.deepEqual(await observeWasmHostContract({...input,fixtureId}),result);
  if(fixtureId==='compatible'){
   assert.deepEqual(result.observation.calls,[{kind:'i32',value:6},{kind:'i64',value:'9'}]);
   assert.equal(result.observation.result,27);assert.equal(result.observation.memoryValue,27);
   assert.equal(result.observation.growFirst,1);assert.equal(result.observation.growSecond,-1);
   assert.equal(result.observation.pages,2);
  } else if(fixtureId==='host-exception'){
   assert.deepEqual(result.observation.calls,[{kind:'i32',value:6}]);assert.equal(result.observation.memoryValue,0);assert.equal(result.observation.exceptionPropagated,true);
  } else if(fixtureId==='out-of-bounds'){
   assert.equal(result.observation.outOfBoundsTrapped,true);assert.equal(result.observation.pages,2);
  } else if(fixtureId.endsWith('import')||fixtureId==='wrong-import-kind'){
   assert.deepEqual(result.observation,{calls:[],linked:false});assert.equal(result.executed,false);
  }
 }
 assert.equal((await observeWasmHostContract({...input,fixtureId:'compatible',source:'(module)'})).status,'BLOCKED');
 assert.equal((await observeWasmHostContract({...input,fixtureId:'compatible',expectedToolchainSha256:'0'.repeat(64)})).status,'BLOCKED');
 const abort=new AbortController();abort.abort();assert.equal((await observeWasmHostContract({...input,fixtureId:'compatible',signal:abort.signal})).status,'BLOCKED');
});

import {languageRequirementTrace} from '../src/language-requirement-trace.js';
test('Wasm JS host evidence attaches only to participating language requirements',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){const e=row.evidence.find(x=>x.profileId==='registered-wasm-js-host-contract');assert.equal(Boolean(e),['webassembly','javascript'].includes(l.id)&&['LANG-09','LANG-10','LANG-16','LANG-21','LANG-49'].includes(row.id));if(e)assert.equal(row.status,'PARTIALLY_IMPLEMENTED');}
});
