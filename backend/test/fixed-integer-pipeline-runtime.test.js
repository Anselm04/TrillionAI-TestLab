import {test} from 'node:test';
import assert from 'node:assert/strict';
import {registerFixedIntegerPipelineRuntime,observeFixedIntegerPipelineRuntime,validateFixedIntegerPipelineRuntimeReport} from '../src/fixed-integer-pipeline-runtime.js';
const enabled=process.env.TESTLAB_GO_DEPENDENCY_BIN&&(process.env.TESTLAB_GO_INTERVAL_WORKER||process.env.TESTLAB_GO_SYNTAX)&&process.env.TESTLAB_PYTHON_SCALAR_BIN&&process.env.TESTLAB_Z3_LIBRARY;
test('actual native four-language fixed pipeline confirms declared integer interface transfers and detects mutant',{skip:!enabled,timeout:120000},async()=>{
 const tool=await registerFixedIntegerPipelineRuntime(),req={revisionSha256:'a'.repeat(64),expectedToolchainSha256:tool.toolchainSha256};
 const r=await observeFixedIntegerPipelineRuntime(req);assert.equal(r.status,'FIXED_INTEGER_PIPELINE_RUNTIME_MATCHED',JSON.stringify(r));assert.deepEqual(r.returnInterval,{min:3,max:21});
 assert.deepEqual(r.records.map(v=>v.mismatches),[0,4]);assert.equal(validateFixedIntegerPipelineRuntimeReport(r,req.revisionSha256,req.expectedToolchainSha256),true);
 const wrong=structuredClone(r);wrong.records[0].cases[0].stages[1].input=99;assert.equal(validateFixedIntegerPipelineRuntimeReport(wrong,req.revisionSha256,req.expectedToolchainSha256),false);
 const repeated=await observeFixedIntegerPipelineRuntime(req);assert.deepEqual(r,repeated);
});

test('existing four-language runtime pipeline supplies scoped whole-system behaviour evidence',async()=>{
 const {languageRequirementTrace}=await import('../src/language-requirement-trace.js');
 for(const language of languageRequirementTrace().languages){
  const row=language.requirements.find(r=>r.id==='LANG-25');
  assert.equal(row.evidence.some(e=>e.profileId==='registered-fixed-integer-pipeline-runtime'),['javascript','typescript','python','go'].includes(language.id));
 }
});
