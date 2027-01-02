import {test} from 'node:test';
import assert from 'node:assert/strict';
import {registerNativeCrossRuntimeAbiToolchain,observeNativeCrossRuntimeAbi} from '../src/native-cross-runtime-abi.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const revisionSha256='a'.repeat(64),env=process.env;
const enabled={python:env.TESTLAB_PYTHON_FFI_BIN||env.TESTLAB_SYSTEMS_COMPILERS==='1',dart:env.TESTLAB_DART_BIN,csharp:env.TESTLAB_DOTNET_BIN};
for(const language of ['python','dart','csharp'])test('actual C and '+language+' fixed aggregate ABI readback, by-value call and negative layout/export/oracle controls',{skip:!enabled[language],timeout:300000},async()=>{
 const pin=await registerNativeCrossRuntimeAbiToolchain({language}),req={language,fixtureId:'compatible',revisionSha256,expectedToolchainSha256:pin.toolchainSha256};
 const good=await observeNativeCrossRuntimeAbi(req);
 assert.equal(good.status,'ABI_FIXTURE_MATCHED',JSON.stringify(good));assert.equal(good.executedCustomerSource,false);assert.equal(good.invokedByValue,true);
 assert.equal(good.observed,21949);assert.deepEqual(good.fields,[19,287454020,21862]);
 assert.deepEqual(await observeNativeCrossRuntimeAbi(req),good);
 for(const id of ['field-order-drift','field-width-drift']){
  const wrong=await observeNativeCrossRuntimeAbi({...req,fixtureId:id});assert.equal(wrong.status,'ABI_LAYOUT_MISMATCH',JSON.stringify(wrong));assert.equal(wrong.invokedByValue,false);
 }
 const missing=await observeNativeCrossRuntimeAbi({...req,fixtureId:'missing-export'});assert.equal(missing.status,'ABI_MISSING_EXPORT');assert.equal(missing.executionAttempted,false);
 const wrongOracle=await observeNativeCrossRuntimeAbi({...req,fixtureId:'wrong-oracle'});assert.equal(wrongOracle.status,'ABI_FIXTURE_MISMATCHED');assert.equal(wrongOracle.observed,21949);
 assert.equal((await observeNativeCrossRuntimeAbi({...req,expectedToolchainSha256:'b'.repeat(64)})).reason,'TOOLCHAIN_MISMATCH');
 assert.equal((await observeNativeCrossRuntimeAbi({...req,source:'external code'})).reason,'UNREGISTERED_INPUT');
});

test('cross-runtime and JNI evidence attaches only to related scoped language interoperability/runtime criteria',()=>{for(const l of languageRequirementTrace().languages)for(const row of l.requirements){const a=row.evidence.find(p=>p.profileId==='registered-cross-runtime-c-aggregate-abi'),j=row.evidence.find(p=>p.profileId==='registered-native-jni-abi');const scoped=['LANG-09','LANG-16','LANG-49'].includes(row.id);assert.equal(Boolean(a),scoped&&['c','python','dart','csharp'].includes(l.id));assert.equal(Boolean(j),scoped&&['c','java'].includes(l.id));if(a||j)assert.equal(row.status,'PARTIALLY_IMPLEMENTED');}});
