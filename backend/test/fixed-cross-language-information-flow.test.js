import {test} from 'node:test';
import assert from 'node:assert/strict';
import {registerCrossLanguageInformationFlow,observeCrossLanguageInformationFlow} from '../src/fixed-cross-language-information-flow.js';
test('actual native JS and CPython boundary carries the traced sensitivity label to a declared policy sink',{skip:!process.env.TESTLAB_PYTHON_SCALAR_BIN,timeout:120000},async()=>{
 const pin=await registerCrossLanguageInformationFlow(),req={revisionSha256:'a'.repeat(64),expectedToolchainSha256:pin.toolchainSha256};
 for(const [fixtureId,label,classification] of [['sensitive-unapproved','SENSITIVE','LEAK'],['sensitive-approved','SENSITIVE','AUTHORIZED'],['public-unapproved','PUBLIC','PUBLIC']]){
  const result=await observeCrossLanguageInformationFlow({...req,fixtureId});assert.equal(result.status,'FIXED_BOUNDARY_FLOW_MATCHED',JSON.stringify(result));assert.equal(result.boundary.sourceOrigin,label);assert.equal(result.boundary.classification,classification);assert.equal(result.executedCustomerSource,false);assert.equal(result.sourceProved,false);assert.deepEqual(await observeCrossLanguageInformationFlow({...req,fixtureId}),result);
 }
 assert.equal((await observeCrossLanguageInformationFlow({...req,fixtureId:'sensitive-unapproved',source:'foreign'})).status,'BLOCKED');
});
