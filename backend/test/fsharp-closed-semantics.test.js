import {test} from 'node:test';
import assert from 'node:assert/strict';
import {registerFSharpClosedToolchain,observeClosedFSharpSemantics} from '../src/fsharp-closed-semantics.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const revisionSha256='a'.repeat(64),enabled=process.env.TESTLAB_DOTNET_BIN;
const files=[
 {path:'src/Util.fs',source:'module Fixture.Util\nlet twice (x:int) = x + x\nlet twiceLong (x:int64) = x + x\n'},
 {path:'src/Runner.fs',source:'module Fixture.Runner\nlet run (x:int) =\n    let local = Fixture.Util.twice x\n    local\nlet runLong (x:int64) =\n    let local = Fixture.Util.twiceLong x\n    local\n'},
];
test('actual FSharp Compiler Service attributes submitted ordered multi-file function and local references',{skip:!enabled},async()=>{
 const pin=await registerFSharpClosedToolchain();
 const request={files,revisionSha256,expectedToolchainSha256:pin.toolchainSha256};
 const r=await observeClosedFSharpSemantics(request);
 assert.equal(r.status,'SEMANTICS_OBSERVED',JSON.stringify(r));assert.equal(r.executedCustomerSource,false);
 const obs=r.observation,byId=new Map(obs.declarations.map(d=>[d.id,d]));
 assert.deepEqual(obs.references.filter(ref=>ref.kind==='FUNCTION_REFERENCE').map(ref=>byId.get(ref.declarationId).type),['int -> int','int64 -> int64']);
 assert.deepEqual(obs.declarations.filter(d=>d.name==='local').map(d=>d.type),['int','int64']);
 assert.deepEqual(obs.dependencies,[{from:'src/Runner.fs',to:'src/Util.fs'}]);
 for(const ref of obs.references){assert.ok(byId.has(ref.declarationId));assert.equal(ref.type,byId.get(ref.declarationId).type);}
 assert.deepEqual(await observeClosedFSharpSemantics(request),r);
});
test('actual compiler requires order, rejects incompatible native types and refuses external member/unknown paths',{skip:!enabled},async()=>{
 const pin=await registerFSharpClosedToolchain();
 const run=files=>observeClosedFSharpSemantics({files,revisionSha256,expectedToolchainSha256:pin.toolchainSha256});
 const wrong=await run([files[0],{path:'src/Runner.fs',source:'module Fixture.Runner\nlet run () = Fixture.Util.twice true\n'}]);
 assert.equal(wrong.status,'COMPILER_REJECTED',JSON.stringify(wrong));assert.ok(wrong.observation.diagnostics.some(d=>/^FS/.test(d.code)));
 assert.equal((await run([...files].reverse())).status,'COMPILER_REJECTED');
 const external=await run([{path:'src/External.fs',source:'module Fixture.External\nlet run (x:int) = System.Math.Abs x\n'}]);
 assert.equal(external.reason,'UNSUPPORTED_SOURCE');
 assert.equal((await run([{path:'../bad.fs',source:'module Fixture.Bad\nlet x=1\n'}])).reason,'SOURCE_ADMISSION_REJECTED');
});

test('actual FSharp compiler service marks only FSharp scoped semantic and reference requirements partial',()=>{
 for(const language of languageRequirementTrace().languages)for(const row of language.requirements){
  const p=row.evidence.find(e=>e.profileId==='submitted-fsharp-native-closed-semantics');
  assert.equal(Boolean(p),language.id==='fsharp'&&['LANG-05','LANG-06','LANG-08','LANG-21'].includes(row.id));
  if(p){assert.equal(row.status,'PARTIALLY_IMPLEMENTED');assert.equal(p.qualification,'PARTIAL');}
 }
});
