import {test} from 'node:test';
import assert from 'node:assert/strict';
import {registerFixedScriptIntegerPipeline,observeFixedScriptIntegerPipeline,validateFixedScriptIntegerPipelineReport} from '../src/fixed-script-integer-pipeline.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const enabled=process.env.TESTLAB_PHP_STATIC_BIN&&process.env.TESTLAB_RUBY_STATIC_BIN&&process.env.TESTLAB_LUAC_STATIC_BIN&&process.env.TESTLAB_LUA_RUNTIME_BIN&&process.env.TESTLAB_Z3_LIBRARY;
test('actual PHP, Ruby and Lua interpreters transfer integers and detect a deliberate native runtime mutation',{skip:!enabled,timeout:120000},async()=>{
 const t=await registerFixedScriptIntegerPipeline(),req={revisionSha256:'a'.repeat(64),expectedToolchainSha256:t.toolchainSha256},r=await observeFixedScriptIntegerPipeline(req);
 assert.equal(r.status,'FIXED_SCRIPT_INTEGER_PIPELINE_MATCHED',JSON.stringify(r));assert.deepEqual(r.returnInterval,{min:-4,max:26});assert.deepEqual(r.records.map(v=>v.mismatches),[0,4]);
 assert.deepEqual(r.records[0].cases.map(c=>c.stages.at(-1).output),[-4,5,11,26]);
 assert.equal(validateFixedScriptIntegerPipelineReport(r,req.revisionSha256,req.expectedToolchainSha256),true);
 const wrong=structuredClone(r);wrong.records[0].cases[0].stages[1].input=99;assert.equal(validateFixedScriptIntegerPipelineReport(wrong,req.revisionSha256,req.expectedToolchainSha256),false);
 const swapped=structuredClone(r);swapped.records[1].luaSourceSha256=swapped.records[0].luaSourceSha256;assert.equal(validateFixedScriptIntegerPipelineReport(swapped,req.revisionSha256,req.expectedToolchainSha256),false);
 assert.equal((await observeFixedScriptIntegerPipeline({...req,source:'malicious'})).status,'BLOCKED');
 assert.equal((await observeFixedScriptIntegerPipeline({...req,expectedToolchainSha256:'b'.repeat(64)})).reason,'SCRIPT_PIPELINE_TOOLCHAIN_MISMATCH');
 assert.deepEqual(await observeFixedScriptIntegerPipeline(req),r);
});
test('fixed script runtime evidence advances only the three participating languages and scoped requirements',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){
  const e=row.evidence.find(p=>p.profileId==='registered-fixed-script-integer-pipeline');
  assert.equal(Boolean(e),['php','ruby','lua'].includes(l.id)&&['LANG-16','LANG-25','LANG-34','LANG-49'].includes(row.id));if(e)assert.equal(row.status,'PARTIALLY_IMPLEMENTED');
 }
});
