import {test} from 'node:test';
import assert from 'node:assert/strict';
import {nativeDeadlineLanguages,registerNativeDeadlineToolchain,observeNativeDeadline,validateNativeDeadlineReport} from '../src/fixed-native-deadline.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const enabled={javascript:true,typescript:true,dart:process.env.TESTLAB_DART_BIN,csharp:process.env.TESTLAB_DOTNET_BIN,c:process.env.TESTLAB_OBJC_CLANG_BIN,cpp:process.env.TESTLAB_OBJC_CLANG_BIN,python:process.env.TESTLAB_PYTHON_SCALAR_BIN,go:process.env.TESTLAB_GO_DEPENDENCY_BIN,java:process.env.TESTLAB_JAVA_BIN};
for(const language of nativeDeadlineLanguages)test('actual native '+language+' virtual tick deadline and fixed artifact controls reproduce',{skip:!enabled[language],timeout:180000},async()=>{
 const t=await registerNativeDeadlineToolchain({language}),revisionSha256='a'.repeat(64),req={language,revisionSha256,expectedToolchainSha256:t.toolchainSha256},report=await observeNativeDeadline(req);
 assert.equal(report.status,'FIXED_NATIVE_DEADLINE_MATCHED',JSON.stringify(report));assert.deepEqual(report.records.map(r=>r.latencies),[[2,2],[3,3]]);assert.deepEqual(report.records.map(r=>r.missedDeadlines),[0,2]);assert.ok(report.records.every(r=>(['python','go','java','javascript','typescript','dart','csharp'].includes(language)?r.armTarget===null:r.armTarget==='aarch64-none-elf')&&r.armObjectExecuted===false));
 assert.equal(report.hardRealtimeQualified,false);assert.equal(report.physicalHardwareQualified,false);assert.equal(validateNativeDeadlineReport(report,language,revisionSha256,t.toolchainSha256),true);
 if(['javascript','typescript'].includes(language)){const artifact=structuredClone(report);artifact.records[0].hostArtifactSha256='f'.repeat(64);assert.equal(validateNativeDeadlineReport(artifact,language,revisionSha256,t.toolchainSha256),false);}
 const mutant=structuredClone(report);mutant.records[1].rows[3].done=1;assert.equal(validateNativeDeadlineReport(mutant,language,revisionSha256,t.toolchainSha256),false);assert.deepEqual(await observeNativeDeadline(req),report);
});
test('native deadline evidence scoped to enrolled languages LANG-16/37',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){const e=row.evidence.find(x=>x.profileId==='registered-fixed-native-deadline');assert.equal(Boolean(e),nativeDeadlineLanguages.includes(l.id)&&['LANG-16','LANG-37'].includes(row.id));if(e)assert.equal(row.status,'PARTIALLY_IMPLEMENTED');}
});
