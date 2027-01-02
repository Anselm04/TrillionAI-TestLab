import {test} from 'node:test';
import assert from 'node:assert/strict';
import {registerNativeTargetLayoutToolchain,observeFixedNativeTargetLayout,validateFixedNativeTargetLayout} from '../src/fixed-native-target-layout.js';
const enabled=process.env.TESTLAB_C_BINDINGS_NATIVE||process.env.TESTLAB_SYSTEMS_COMPILERS;
for(const language of ['c','cpp'])test('actual '+language+' freestanding 32/64-bit ELF targets expose distinct ABI layouts without executing',{skip:!enabled,timeout:120000},async()=>{
 const tool=await registerNativeTargetLayoutToolchain({language}),revisionSha256='a'.repeat(64),req={language,revisionSha256,expectedToolchainSha256:tool.toolchainSha256};
 assert.equal(tool.loadedClosure.scope,'OBSERVED_DYNAMIC_LOADER_CLOSURE_ONLY');assert.equal(tool.loadedClosure.completeToolchainTrust,false);
 const a=await observeFixedNativeTargetLayout(req),b=await observeFixedNativeTargetLayout(req);
 assert.equal(a.status,'FIXED_NATIVE_TARGET_LAYOUT_MATCHED',JSON.stringify(a));assert.deepEqual(a,b);
 assert.deepEqual(a.targets.map(v=>[v.bits,v.machine,v.layout.pointerBytes,v.layout.packetBytes]),[[32,3,4,16],[64,62,8,32]]);
 assert.deepEqual(a.targets.map(v=>v.layout.offsets),[[0,4,8,12],[0,8,16,24]]);
 assert.equal(a.executed,false);assert.equal(a.executedCustomerSource,false);
 assert.equal(validateFixedNativeTargetLayout(a,language,revisionSha256,tool.toolchainSha256),true);
 const changed=structuredClone(a);changed.targets[0].layout.pointerBytes=8;
 assert.equal(validateFixedNativeTargetLayout(changed,language,revisionSha256,tool.toolchainSha256),false);
 assert.equal((await observeFixedNativeTargetLayout({...req,expectedToolchainSha256:'b'.repeat(64)})).status,'BLOCKED');
});
