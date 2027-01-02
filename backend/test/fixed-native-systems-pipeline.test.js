import {test} from 'node:test';
import assert from 'node:assert/strict';
import {registerNativeSystemsPipeline,observeNativeSystemsPipeline,validateNativeSystemsPipelineReport} from '../src/fixed-native-systems-pipeline.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const enabled=process.env.TESTLAB_OBJC_CLANG_BIN&&process.env.TESTLAB_JAVA_BIN&&process.env.TESTLAB_RUSTC&&process.env.TESTLAB_Z3_LIBRARY;
test('actual compiled systems pipeline crosses C, C++, Java and Rust process boundaries with exact independent model and native mutation',{skip:!enabled,timeout:180000},async()=>{
 const t=await registerNativeSystemsPipeline(),req={revisionSha256:'a'.repeat(64),expectedToolchainSha256:t.toolchainSha256},r=await observeNativeSystemsPipeline(req);
 assert.equal(r.status,'FIXED_NATIVE_SYSTEMS_PIPELINE_MATCHED',JSON.stringify(r));assert.deepEqual(r.returnInterval,{min:0,max:30});assert.deepEqual(r.records.map(v=>v.mismatches),[0,4]);
 assert.deepEqual(r.records[0].cases.map(c=>c.stages.at(-1).output),[0,9,15,30]);
 assert.equal(validateNativeSystemsPipelineReport(r,req.revisionSha256,req.expectedToolchainSha256),true);
 const wrong=structuredClone(r);wrong.records[0].cases[0].stages[1].input=99;assert.equal(validateNativeSystemsPipelineReport(wrong,req.revisionSha256,req.expectedToolchainSha256),false);
 const swapped=structuredClone(r);swapped.records[1].rustArtifactSha256=swapped.records[0].rustArtifactSha256;assert.equal(validateNativeSystemsPipelineReport(swapped,req.revisionSha256,req.expectedToolchainSha256),false);
 assert.deepEqual(await observeNativeSystemsPipeline(req),r);
});
test('new native systems runtime evidence is restricted to the four participating languages and three scoped requirements',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){
  const e=row.evidence.find(p=>p.profileId==='registered-fixed-native-systems-pipeline');
  assert.equal(Boolean(e),['c','cpp','java','rust'].includes(l.id)&&['LANG-16','LANG-25','LANG-34','LANG-49'].includes(row.id));if(e)assert.equal(row.status,'PARTIALLY_IMPLEMENTED');
 }
});
