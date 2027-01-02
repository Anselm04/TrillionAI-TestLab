import {test} from 'node:test';
import assert from 'node:assert/strict';
import {registerNativeTranslationToolchain,observeNativeTranslationValidation,validateNativeTranslationReport,nativeTranslationLanguages} from '../src/fixed-native-translation-validation.js';
const enabled={c:process.env.TESTLAB_C_BINDINGS_NATIVE||process.env.TESTLAB_SYSTEMS_COMPILERS,cpp:process.env.TESTLAB_C_BINDINGS_NATIVE||process.env.TESTLAB_SYSTEMS_COMPILERS,go:process.env.TESTLAB_GO_DEPENDENCY_BIN,python:process.env.TESTLAB_PYTHON_SCALAR_BIN};
for(const language of nativeTranslationLanguages)test('native '+language+' translation preserves a complete finite input domain and detects deliberate drift',{skip:!enabled[language],timeout:240000},async()=>{
 const tool=await registerNativeTranslationToolchain({language}),req={language,revisionSha256:'a'.repeat(64),expectedToolchainSha256:tool.toolchainSha256};
 const result=await observeNativeTranslationValidation(req);
 assert.equal(result.status,'FIXED_TRANSLATION_VALIDATION_MATCHED',JSON.stringify(result));assert.equal(result.inputCount,256);
 assert.deepEqual(result.variants.map(x=>[x.id,x.mismatchCount]),[['baseline',0],['optimized',0],['mutant',1]]);
 assert.notEqual(result.variants[0].artifactSha256,result.variants[1].artifactSha256);
 assert.deepEqual(result.variants[2].firstMismatch,{x:7,y:11,expected:result.variants[2].firstMismatch.expected,actual:result.variants[2].firstMismatch.expected+1});
 assert.equal(validateNativeTranslationReport(result,language,req.revisionSha256,tool.toolchainSha256),true);
 const drift=structuredClone(result);drift.variants[1].mismatchCount=1;
 assert.equal(validateNativeTranslationReport(drift,language,req.revisionSha256,tool.toolchainSha256),false);
 drift.variants[0]=null;assert.equal(validateNativeTranslationReport(drift,language,req.revisionSha256,tool.toolchainSha256),false);
 assert.equal((await observeNativeTranslationValidation({...req,expectedToolchainSha256:'b'.repeat(64)})).status,'BLOCKED');
});

import {evaluateFixedNativeTranslationModel} from '../src/formal-fixed-native-translation.js';
const library=process.env.TESTLAB_Z3_LIBRARY;
test('actual native C finite-domain observation agrees with pinned Z3 recurrence and deliberate counterexample',{skip:!library,timeout:120000},async()=>{
 const language='c',revisionSha256='a'.repeat(64),tool=await registerNativeTranslationToolchain({language}),toolchainSha256=tool.toolchainSha256;
 const report=await observeNativeTranslationValidation({language,revisionSha256,expectedToolchainSha256:toolchainSha256});
 const config={library,librarySha256:process.env.TESTLAB_Z3_SHA256,version:process.env.TESTLAB_Z3_VERSION};
 const proof=await evaluateFixedNativeTranslationModel({report,language,revisionSha256,toolchainSha256,config});
 assert.equal(proof.status,'PROVEN_WITHIN_STATED_ASSUMPTIONS',JSON.stringify(proof));assert.deepEqual(proof.solver.results,['unsat','sat']);assert.equal(proof.domainCount,256);assert.equal(proof.counterexample.x,7);assert.equal(proof.counterexample.y,11);
 const tampered=structuredClone(report);tampered.variants[2].firstMismatch.x=8;
 assert.equal((await evaluateFixedNativeTranslationModel({report:tampered,language,revisionSha256,toolchainSha256,config})).reason,'NATIVE_DOMAIN_UNCONFIRMED');
});

test('actual CPython optimized finite-domain artifacts agree with pinned Z3 recurrence and counterexample',{skip:!library||!enabled.python,timeout:120000},async()=>{
 const language='python',revisionSha256='a'.repeat(64),tool=await registerNativeTranslationToolchain({language}),toolchainSha256=tool.toolchainSha256;
 const report=await observeNativeTranslationValidation({language,revisionSha256,expectedToolchainSha256:toolchainSha256});
 const config={library,librarySha256:process.env.TESTLAB_Z3_SHA256,version:process.env.TESTLAB_Z3_VERSION};
 const proof=await evaluateFixedNativeTranslationModel({report,language,revisionSha256,toolchainSha256,config});
 assert.equal(proof.status,'PROVEN_WITHIN_STATED_ASSUMPTIONS',JSON.stringify(proof));assert.deepEqual(proof.solver.results,['unsat','sat']);assert.equal(proof.domainCount,256);assert.equal(proof.counterexample.x,7);assert.equal(proof.counterexample.y,11);
 const altered=structuredClone(report);altered.scope.revisionSha256='b'.repeat(64);
 assert.equal((await evaluateFixedNativeTranslationModel({report:altered,language,revisionSha256,toolchainSha256,config})).reason,'NATIVE_DOMAIN_UNCONFIRMED');
});
