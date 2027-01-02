import {test} from 'node:test';
import assert from 'node:assert/strict';
import {registerCSharpSemanticToolchain,observeClosedCSharpSemantics} from '../src/csharp-closed-semantics.js';
const revisionSha256='a'.repeat(64),wrong='b'.repeat(64);
const sources=[
 {path:'src/Math.cs',source:'namespace Calc; public static class Math { public static int Twice(int x) { return x + x; } public static long Twice(long x) { return x + x; } public static long Widen(long x) { return x; } }'},
 {path:'src/Runner.cs',source:'namespace Calc; public static class Runner { public static long Run(long x) { var local = Math.Twice(x); return local; } public static int Small(int x) { var local = Math.Twice(x); return local; } public static long Convert(int n) { return Math.Widen(n); } }'}
];
const request={files:sources,revisionSha256,expectedToolchainSha256:wrong};
test('closed C# admission rejects path traversal, duplicate path casing, external command inputs, directives and source budgets before compiler',async()=>{
 for(const files of [
  [{path:'../bad.cs',source:'class X {}'}],
  [{path:'a.cs',source:'class X {}'},{path:'A.cs',source:'class Y {}'}],
  [{path:'a.cs',source:'#load "secret.cs"'}],
  [{path:'a.cs',source:'x'.repeat(8193)}],
  [{path:'a.cs',source:'('.repeat(65)}],
  [{path:'a.cs',source:'class X {}',command:'/usr/bin/true'}],
  [{path:'a.cs',source:'class Māori {}'}],
 ]){
  const result=await observeClosedCSharpSemantics({...request,files});assert.equal(result.reason,'SOURCE_ADMISSION_REJECTED');
  assert.equal(result.executedCustomerSource,false);
 }
 for(const extra of [{binary:'/usr/bin/true'},{args:[]},{source:'external'},{revisionSha256:1}]){
  assert.equal((await observeClosedCSharpSemantics({...request,...extra})).reason,'UNREGISTERED_INPUT');
 }
 assert.equal((await observeClosedCSharpSemantics({...request,signal:AbortSignal.abort()})).reason,'CANCELLED');
});
test('actual Roslyn binds multi-file overloads, inferred locals, parameter conversion and submitted dependency edges',{skip:!process.env.TESTLAB_DOTNET_BIN},async()=>{
 const pin=await registerCSharpSemanticToolchain();
 assert.equal(pin.sdk,'8.0.408');
 const enrolled={...request,expectedToolchainSha256:pin.toolchainSha256};
 const [a,b]=await Promise.all([observeClosedCSharpSemantics(enrolled),observeClosedCSharpSemantics({...enrolled,files:[...sources].reverse()})]);
 for(const r of [a,b]){assert.equal(r.status,'SEMANTICS_OBSERVED',JSON.stringify(r));assert.equal(r.executed,false);assert.equal(r.executedCustomerSource,false);assert.equal(r.productionReady,false);}
 assert.deepEqual(a,b);
 const obs=a.observation,byId=new Map(obs.declarations.map(d=>[d.id,d]));
 assert.equal(obs.calls.length,3);
 assert.equal(byId.get(obs.calls[0].targetId).type,'long');
 assert.equal(byId.get(obs.calls[1].targetId).type,'int');
 assert.equal(obs.calls[2].arguments[0].type,'int');
 assert.equal(obs.calls[2].arguments[0].convertedType,'long');
 assert.equal(obs.calls[2].arguments[0].parameterType,'long');
 assert.deepEqual(obs.dependencies,[{from:'src/Runner.cs',to:'src/Math.cs'}]);
 const locals=obs.declarations.filter(d=>d.kind==='LOCAL');
 assert.deepEqual(locals.map(d=>[d.name,d.type]),[['local','long'],['local','int']]);
 assert.notEqual(locals[0].id,locals[1].id);
 for(const local of locals)assert.ok(obs.references.some(r=>r.declarationId===local.id&&r.type===local.type));
 for(const d of obs.declarations){
  const source=sources.find(f=>f.path===d.range.path).source;
  assert.equal(source.slice(d.range.startByte,d.range.endByte),d.name);
 }
 assert.equal((await observeClosedCSharpSemantics(request)).reason,'TOOLCHAIN_MISMATCH');
});
test('actual compiler rejects wrong argument and unresolved cross-file provider; closed policy refuses framework members, imports and execution syntax',{skip:!process.env.TESTLAB_DOTNET_BIN},async()=>{
 const pin=await registerCSharpSemanticToolchain();
 const run=files=>observeClosedCSharpSemantics({...request,files,expectedToolchainSha256:pin.toolchainSha256});
 const wrongArgument={path:'src/Runner.cs',source:'namespace Calc; public static class Runner { public static int Run() { return Math.Twice(true); } }'};
 const bad=await run([sources[0],wrongArgument]);
 assert.equal(bad.status,'COMPILER_REJECTED',JSON.stringify(bad));assert.ok(bad.observation.diagnostics.some(d=>d.code==='CS1503'&&d.range.path===wrongArgument.path));
 const missing=await run([sources[1]]);
 assert.equal(missing.status,'COMPILER_REJECTED',JSON.stringify(missing));assert.ok(missing.observation.diagnostics.some(d=>d.code==='CS0103'||d.code==='CS0117'));
 for(const code of [
  'public static class X { public static int Run() { return System.Int32.MaxValue; } }',
  'using System; public static class X { public static int Run() { return 1; } }',
  'public static class X { public static int Run() { return new int[1].Length; } }',
 ]){
  const result=await run([{path:'X.cs',source:code}]);
  assert.equal(result.reason,'UNSUPPORTED_SOURCE',JSON.stringify(result));assert.equal(result.executedCustomerSource,false);
 }
});
