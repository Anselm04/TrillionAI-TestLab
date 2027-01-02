import {test} from 'node:test';
import assert from 'node:assert/strict';
import {registerNativeNumericalToolchain,observeNativeNumericalContract,nativeNumericalLanguages,validateNativeNumericalReport} from '../src/fixed-native-numerical-contract.js';
const enabled={javascript:true,typescript:true,dart:process.env.TESTLAB_DART_BIN,csharp:process.env.TESTLAB_DOTNET_BIN,python:true,java:process.env.TESTLAB_JAVA_BIN,go:process.env.TESTLAB_GO_DEPENDENCY_BIN,c:process.env.TESTLAB_SYSTEMS_COMPILERS==='1'||process.env.TESTLAB_OBJC_CLANG_BIN,cpp:process.env.TESTLAB_SYSTEMS_COMPILERS==='1'||process.env.TESTLAB_OBJC_CLANG_BIN};
for(const language of nativeNumericalLanguages)test('actual '+language+' numeric operations agree with fixed IEEE and exact integer oracles',{skip:!enabled[language],timeout:180000},async()=>{
 const tool=await registerNativeNumericalToolchain({language}),req={language,revisionSha256:'a'.repeat(64),expectedToolchainSha256:tool.toolchainSha256};
 const r=await observeNativeNumericalContract(req);assert.equal(r.status,'FIXED_NATIVE_NUMERICAL_CONTRACT_MATCHED',JSON.stringify(r));assert.equal(r.records.length,11);assert.ok(r.records.every(x=>x.matched));
 assert.equal(r.records.filter(x=>x.classification==='PRECISION_LOSS_OBSERVED').length,2);assert.equal(r.records.find(x=>x.id==='negative-zero').value,'8000000000000000');assert.equal(r.records.find(x=>x.id==='exact-integer').value,'9007199254740993');
 assert.equal(r.records.find(x=>x.id==='division-zero').kind,language==='python'?'EXCEPTION':'BITS');assert.equal(r.records.find(x=>x.id==='sqrt-negative').kind,language==='python'?'EXCEPTION':'NAN');assert.equal(r.proof,'NOT_A_PROOF');assert.equal(r.executedCustomerSource,false);
 assert.equal(validateNativeNumericalReport(r,language,req.revisionSha256,req.expectedToolchainSha256),true);
 if(language==='typescript'){const wrong=structuredClone(r);wrong.artifactSha256='b'.repeat(64);assert.equal(validateNativeNumericalReport(wrong,language,req.revisionSha256,req.expectedToolchainSha256),false);}
 assert.equal((await observeNativeNumericalContract({...req,expectedToolchainSha256:'b'.repeat(64)})).status,'BLOCKED');
});

test('native numeric evidence only advances enrolled language requirements',async()=>{
 const {languageRequirementTrace}=await import('../src/language-requirement-trace.js');
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){
  const p=row.evidence.find(x=>x.profileId==='registered-fixed-native-numerical-contract');
  assert.equal(Boolean(p),nativeNumericalLanguages.includes(l.id)&&['LANG-16','LANG-30','LANG-31','LANG-36'].includes(row.id));if(p)assert.equal(row.status,'PARTIALLY_IMPLEMENTED');
 }
});
