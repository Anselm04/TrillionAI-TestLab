import {test} from 'node:test';
import assert from 'node:assert/strict';
import {registerNativeCrossRuntimeAbiToolchain,observeNativeCrossRuntimeResources} from '../src/native-cross-runtime-abi.js';
const env=process.env,enabled={python:env.TESTLAB_PYTHON_FFI_BIN||env.TESTLAB_SYSTEMS_COMPILERS==='1',dart:env.TESTLAB_DART_BIN,csharp:env.TESTLAB_DOTNET_BIN};
for(const language of ['python','dart','csharp'])test('actual native C resource lifecycle through '+language+' verifies cleanup, caught exception, leaked counter and stale double release',{skip:!enabled[language],timeout:300000},async()=>{
 const tool=await registerNativeCrossRuntimeAbiToolchain({language}),req={language,fixtureId:'cleanup',revisionSha256:'a'.repeat(64),expectedToolchainSha256:tool.toolchainSha256};
 const a=await observeNativeCrossRuntimeResources(req);assert.equal(a.status,'RESOURCE_CLEANUP_MATCHED',JSON.stringify(a));assert.deepEqual(a.observation.stats,[0,1,1,0]);assert.equal(a.executedCustomerSource,false);
 const ex=await observeNativeCrossRuntimeResources({...req,fixtureId:'exception-cleanup'});assert.equal(ex.status,'RESOURCE_CLEANUP_MATCHED',JSON.stringify(ex));assert.equal(ex.observation.caught,1);assert.deepEqual(ex.observation.stats,[0,1,1,0]);
 const leak=await observeNativeCrossRuntimeResources({...req,fixtureId:'leaked-handle'});assert.equal(leak.status,'RESOURCE_LEAK_OBSERVED',JSON.stringify(leak));assert.deepEqual(leak.observation.stats,[1,1,0,0]);
 const stale=await observeNativeCrossRuntimeResources({...req,fixtureId:'stale-handle'});assert.equal(stale.status,'RESOURCE_STALE_ACCESS_REJECTED',JSON.stringify(stale));assert.deepEqual(stale.observation.stats,[0,2,2,2]);
 const wrong=await observeNativeCrossRuntimeResources({...req,fixtureId:'wrong-oracle'});assert.equal(wrong.status,'RESOURCE_FIXTURE_MISMATCHED',JSON.stringify(wrong));
 assert.deepEqual(await observeNativeCrossRuntimeResources(req),a);
 assert.equal((await observeNativeCrossRuntimeResources({...req,source:'external'})).reason,'UNREGISTERED_INPUT');
});

import {registerNativeJniToolchain,observeNativeJniResources} from '../src/native-jni-abi.js';
test('actual Java JNI native handle lifecycle matches normal/exception cleanup, leaked counter and stale release controls',{skip:!env.TESTLAB_JAVA_BIN&&env.TESTLAB_SYSTEMS_COMPILERS!=='1',timeout:300000},async()=>{
 const tool=await registerNativeJniToolchain(),req={fixtureId:'cleanup',revisionSha256:'a'.repeat(64),expectedToolchainSha256:tool.toolchainSha256};
 const r=await observeNativeJniResources(req);assert.equal(r.status,'RESOURCE_CLEANUP_MATCHED',JSON.stringify(r));assert.deepEqual(r.observation.stats,[0,1,1,0]);assert.equal(r.executedCustomerSource,false);
 const ex=await observeNativeJniResources({...req,fixtureId:'exception-cleanup'});assert.equal(ex.status,'RESOURCE_CLEANUP_MATCHED',JSON.stringify(ex));assert.equal(ex.observation.caught,1);
 const leak=await observeNativeJniResources({...req,fixtureId:'leaked-handle'});assert.equal(leak.status,'RESOURCE_LEAK_OBSERVED');assert.deepEqual(leak.observation.stats,[1,1,0,0]);
 const stale=await observeNativeJniResources({...req,fixtureId:'stale-handle'});assert.equal(stale.status,'RESOURCE_STALE_ACCESS_REJECTED');assert.deepEqual(stale.observation.stats,[0,2,2,2]);
 const wrong=await observeNativeJniResources({...req,fixtureId:'wrong-oracle'});assert.equal(wrong.status,'RESOURCE_FIXTURE_MISMATCHED');
 assert.deepEqual(await observeNativeJniResources(req),r);
});
