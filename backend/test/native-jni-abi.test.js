import {test} from 'node:test';
import assert from 'node:assert/strict';
import {registerNativeJniToolchain,observeNativeJniAbi} from '../src/native-jni-abi.js';
const enabled=process.env.TESTLAB_JAVA_BIN||process.env.TESTLAB_SYSTEMS_COMPILERS==='1';
test('real javac JNI header and native C compiler/linker/JVM exercise fixed descriptor and reject signature/export/oracle drift',{skip:!enabled,timeout:300000},async()=>{
 const pin=await registerNativeJniToolchain(),req={fixtureId:'compatible',revisionSha256:'a'.repeat(64),expectedToolchainSha256:pin.toolchainSha256};
 const a=await observeNativeJniAbi(req);assert.equal(a.status,'JNI_FIXTURE_MATCHED',JSON.stringify(a));assert.equal(a.jniDescriptor,'(IJ)J');assert.equal(a.value,21);assert.equal(a.executedCustomerSource,false);assert.deepEqual(await observeNativeJniAbi(req),a);
 const wrong=await observeNativeJniAbi({...req,fixtureId:'signature-drift'});assert.equal(wrong.status,'JNI_SIGNATURE_REJECTED',JSON.stringify(wrong));assert.equal(wrong.executionAttempted,false);
 const missing=await observeNativeJniAbi({...req,fixtureId:'missing-export'});assert.equal(missing.status,'JNI_MISSING_EXPORT',JSON.stringify(missing));assert.equal(missing.executionAttempted,false);
 const oracle=await observeNativeJniAbi({...req,fixtureId:'wrong-oracle'});assert.equal(oracle.status,'JNI_FIXTURE_MISMATCHED',JSON.stringify(oracle));
 assert.equal((await observeNativeJniAbi({...req,source:'external'})).reason,'UNREGISTERED_INPUT');
});
