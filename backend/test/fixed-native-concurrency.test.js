import {test} from 'node:test';
import assert from 'node:assert/strict';
import {registerNativeConcurrencyToolchain,observeNativeConcurrency,validateNativeConcurrencyReport,nativeConcurrencyLanguages} from '../src/fixed-native-concurrency.js';
const enabled={javascript:true,python:true,java:process.env.TESTLAB_JAVA_BIN,go:process.env.TESTLAB_GO_DEPENDENCY_BIN,c:process.env.TESTLAB_C_BINDINGS_NATIVE||process.env.TESTLAB_SYSTEMS_COMPILERS,cpp:process.env.TESTLAB_C_BINDINGS_NATIVE||process.env.TESTLAB_SYSTEMS_COMPILERS};
for(const language of nativeConcurrencyLanguages)test('actual '+language+' concurrent workers detect deterministic lost update against atomic control',{skip:!enabled[language],timeout:180000},async()=>{
 const tool=await registerNativeConcurrencyToolchain({language}),revisionSha256='a'.repeat(64),req={language,revisionSha256,expectedToolchainSha256:tool.toolchainSha256};
 const result=await observeNativeConcurrency(req);assert.equal(result.status,'FIXED_NATIVE_CONCURRENCY_MATCHED',JSON.stringify(result));
 assert.deepEqual(result.records.map(v=>[v.id,v.workersCompleted,v.finalValue,v.lostUpdates]),[['atomic',2,2,0],['read-modify-write',2,1,1]]);
 assert.equal(result.executedCustomerSource,false);assert.equal(result.nativeDataRaceDetector,'NOT_RUN');
 if(['c','cpp'].includes(language))assert.match(result.runtimeComponentsSha256,/^[a-f0-9]{64}$/);
 assert.equal(validateNativeConcurrencyReport(result,language,revisionSha256,tool.toolchainSha256),true);
 const changed=structuredClone(result);changed.records[1].lostUpdates=0;assert.equal(validateNativeConcurrencyReport(changed,language,revisionSha256,tool.toolchainSha256),false);
 const repeated=await observeNativeConcurrency(req);assert.deepEqual(repeated,result);
});

test('fixed native concurrency coverage remains scoped to registered worker languages',async()=>{
 const {languageRequirementTrace}=await import('../src/language-requirement-trace.js');
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){const e=row.evidence.find(x=>x.profileId==='registered-fixed-native-concurrency');assert.equal(Boolean(e),nativeConcurrencyLanguages.includes(l.id)&&['LANG-11','LANG-16'].includes(row.id));if(e)assert.equal(row.status,'PARTIALLY_IMPLEMENTED');}
});
