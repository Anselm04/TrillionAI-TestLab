import {test} from 'node:test';
import assert from 'node:assert/strict';
import {registerNativeMacroToolchain,observeFixedNativeMacro,validateFixedMacroReport,nativeMacroLanguages} from '../src/fixed-native-macro-origin.js';
const enabled=process.env.TESTLAB_C_BINDINGS_NATIVE||process.env.TESTLAB_SYSTEMS_COMPILERS;
for(const language of nativeMacroLanguages)test('actual '+language+' native macro expansion binds invocation lines and compiled results',{skip:!enabled,timeout:120000},async()=>{
 const tool=await registerNativeMacroToolchain({language}),revisionSha256='a'.repeat(64),req={language,revisionSha256,expectedToolchainSha256:tool.toolchainSha256};
 const result=await observeFixedNativeMacro(req);assert.equal(result.status,'FIXED_MACRO_ORIGIN_MATCHED',JSON.stringify(result));
 assert.deepEqual(result.variants.map(v=>v.results),[[3,4,7,12,19,28,39,52],[4,5,8,13,20,29,40,53]]);
 assert.deepEqual(result.variants[0].origins.map(o=>[o.id,o.invocationLine,o.definitionLines]),[['name',5,[1]],['expression',6,[2,3]]]);
 assert.ok(result.variants.every(v=>v.origins.every(o=>o.attribution==='INVOCATION_LINE_ONLY')));
 assert.notEqual(result.variants[0].artifactSha256,result.variants[1].artifactSha256);
 assert.equal(validateFixedMacroReport(result,language,revisionSha256,tool.toolchainSha256),true);
 const changed=structuredClone(result);changed.variants[0].origins[1].invocationLine=1;
 assert.equal(validateFixedMacroReport(changed,language,revisionSha256,tool.toolchainSha256),false);
 assert.equal((await observeFixedNativeMacro({...req,expectedToolchainSha256:'b'.repeat(64)})).status,'BLOCKED');
});
