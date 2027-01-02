import {test} from 'node:test';
import assert from 'node:assert/strict';
import {nativeRuntimeProtocolLanguages,registerNativeRuntimeProtocolToolchain,observeNativeRuntimeProtocol,validateNativeRuntimeProtocolReport,monitorNativeRuntimeProtocolTrace} from '../src/fixed-native-runtime-protocol.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const enabled={javascript:true,typescript:true,dart:process.env.TESTLAB_DART_BIN,csharp:process.env.TESTLAB_DOTNET_BIN,c:process.env.TESTLAB_C_BINDINGS_NATIVE||process.env.TESTLAB_SYSTEMS_COMPILERS,cpp:process.env.TESTLAB_C_BINDINGS_NATIVE||process.env.TESTLAB_SYSTEMS_COMPILERS,go:process.env.TESTLAB_GO_DEPENDENCY_BIN,java:process.env.TESTLAB_JAVA_BIN};
for(const language of nativeRuntimeProtocolLanguages)test('actual '+language+' resource trace monitor verifies guarded lifecycle and rejects omitted release evidence',{skip:!enabled[language],timeout:120000},async()=>{
 const t=await registerNativeRuntimeProtocolToolchain({language}),revisionSha256='a'.repeat(64),req={language,revisionSha256,expectedToolchainSha256:t.toolchainSha256},r=await observeNativeRuntimeProtocol(req);
 assert.equal(r.status,'FIXED_NATIVE_PROTOCOL_MATCHED',JSON.stringify(r));assert.equal(r.records.length,7);assert.ok(r.records.slice(0,6).every(x=>x.monitorStatus==='MATCHED'));assert.equal(r.records.at(-1).monitorStatus,'REJECTED');
 assert.deepEqual(r.records[2].events.map(e=>e.result),['OPENED','REFUSED','CONSUMED','RELEASED','CLOSED']);assert.deepEqual(r.records[5].events.map(e=>e.result),['OPENED','RELEASED','REFUSED','CLOSED']);
 assert.equal(validateNativeRuntimeProtocolReport(r,language,revisionSha256,t.toolchainSha256),true);assert.equal(r.executedCustomerSource,false);
 if(['javascript','typescript'].includes(language)){const artifact=structuredClone(r);artifact.artifactSha256='f'.repeat(64);assert.equal(validateNativeRuntimeProtocolReport(artifact,language,revisionSha256,t.toolchainSha256),false);}
 const changed=structuredClone(r);changed.records[0].events[2].result='REFUSED';assert.equal(validateNativeRuntimeProtocolReport(changed,language,revisionSha256,t.toolchainSha256),false);
 const trace=changed.records.flatMap(row=>row.events.map(e=>row.id+'|'+e.operation+'|'+e.result)).join('\n');assert.equal(monitorNativeRuntimeProtocolTrace(trace)[0].monitorStatus,'REJECTED');
 assert.equal((await observeNativeRuntimeProtocol({...req,expectedToolchainSha256:'b'.repeat(64)})).status,'BLOCKED');
 assert.deepEqual(await observeNativeRuntimeProtocol(req),r);
});
test('native runtime protocol evidence scoped to enrolled languages LANG-10/16/39',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){const e=row.evidence.find(x=>x.profileId==='registered-fixed-native-runtime-protocol');assert.equal(Boolean(e),nativeRuntimeProtocolLanguages.includes(l.id)&&['LANG-10','LANG-16','LANG-39'].includes(row.id));if(e)assert.equal(row.status,'PARTIALLY_IMPLEMENTED');}
});
