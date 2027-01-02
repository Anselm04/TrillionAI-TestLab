import {test} from 'node:test';
import assert from 'node:assert/strict';
import {registerNativeCoverageFuzzToolchain,observeFixedNativeCoverageFuzz,validateNativeCoverageFuzzReport} from '../src/fixed-native-coverage-fuzz.js';
for(const language of ['javascript','typescript','python','c','cpp','go','java'])test('actual '+language+' native coverage-guided mutation campaign and independent oracle',{skip:language==='java'&&!process.env.TESTLAB_JAVA_BIN||language==='go'&&!process.env.TESTLAB_GO_DEPENDENCY_BIN||['c','cpp'].includes(language)&&process.env.TESTLAB_C_BINDINGS_NATIVE!=='1'&&process.env.TESTLAB_SYSTEMS_COMPILERS!=='1',timeout:180000},async()=>{
 const tool=await registerNativeCoverageFuzzToolchain({language}),input={language,revisionSha256:'a'.repeat(64),expectedToolchainSha256:tool.toolchainSha256};
 const r=await observeFixedNativeCoverageFuzz(input);assert.equal(r.status,'FIXED_NATIVE_FUZZ_MATCHED',JSON.stringify(r));
 assert.equal(validateNativeCoverageFuzzReport(r,language,input.revisionSha256,input.expectedToolchainSha256),true);
 assert.ok(r.campaigns.every(c=>c.cases>=64&&c.mutated>=50&&c.positive&&c.negative&&c.coveredRanges>=12&&c.mismatch===0));
 if(language==='typescript'){const artifact=structuredClone(r);artifact.instrumentedArtifactSha256='b'.repeat(64);assert.equal(validateNativeCoverageFuzzReport(artifact,language,input.revisionSha256,input.expectedToolchainSha256),false);}
 const repeated=await observeFixedNativeCoverageFuzz(input);assert.deepEqual(r,repeated);
 for(const tamper of [x=>x.campaigns[0].rows[0].value=['TOTAL',1],x=>x.campaigns[0].rows[1].gain++,x=>x.campaigns[0].rows[3].inputSha256='b'.repeat(64),x=>x.executedCustomerSource=true]){
  const altered=structuredClone(r);tamper(altered);assert.equal(validateNativeCoverageFuzzReport(altered,language,input.revisionSha256,input.expectedToolchainSha256),false);
 }
 assert.equal((await observeFixedNativeCoverageFuzz({...input,source:'arbitrary'})).status,'BLOCKED');
});
