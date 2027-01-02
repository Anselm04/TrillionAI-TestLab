import {test} from 'node:test';
import assert from 'node:assert/strict';
import {registerCSharpSemanticToolchain,observeClosedCSharpAsyncSemantics} from '../src/csharp-closed-semantics.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const revisionSha256='a'.repeat(64);
const fixture=(body,extra='')=>[{path:'src/Fixture.cs',source:'using System.Threading.Tasks; public static class Fixture { public static async Task<int> Load(int n) { return n; } '+body+' '+extra+' }'}];
test('actual Roslyn binds direct awaited, dropped, forwarded and straight-line stored Task calls',{skip:!process.env.TESTLAB_DOTNET_BIN},async()=>{
 const pin=await registerCSharpSemanticToolchain();
 const files=fixture('public static async Task<int> Run() { await Load(1); Load(2); var pending=Load(3); await pending; return await Load(4); } public static Task<int> Forward(){ return Load(5); }');
 const result=await observeClosedCSharpAsyncSemantics({files,revisionSha256,expectedToolchainSha256:pin.toolchainSha256});
 assert.equal(result.status,'ASYNC_OBSERVED',JSON.stringify(result));assert.equal(result.executedCustomerSource,false);
 const obs=result.observation;
 assert.deepEqual(obs.calls.map(c=>c.disposition),['AWAITED','FLOATING','STORED_AND_AWAITED','AWAITED','FORWARDED']);
 assert.deepEqual(obs.findings.map(f=>f.code),['FLOATING_TASK']);
 for(const c of obs.calls){
  assert.equal(c.callee,'Load');
  assert.equal(c.taskType,'System.Threading.Tasks.Task<int>');
  assert.match(files[0].source.slice(c.range.startByte,c.range.endByte),/^Load\([1-5]\)$/);
  assert.equal(files[0].source.slice(c.targetRange.startByte,c.targetRange.endByte),'Load');
 }
 assert.ok(obs.diagnosticCodes.includes('CS4014'));
});
test('actual C# compiler rejects wrong argument and unawaited async return; conservative branch and external provider policy',{skip:!process.env.TESTLAB_DOTNET_BIN},async()=>{
 const pin=await registerCSharpSemanticToolchain();
 const run=files=>observeClosedCSharpAsyncSemantics({files,revisionSha256,expectedToolchainSha256:pin.toolchainSha256});
 for(const [body,expected] of [
  ['public static async Task<int> Run(){ return await Load(true); }','CS1503'],
  ['public static async Task<int> Run(){ return Load(1); }','CS4016'],
 ]){
  const r=await run(fixture(body));assert.equal(r.status,'COMPILER_REJECTED',JSON.stringify(r));assert.ok(r.observation.diagnostics.some(d=>d.code===expected));
 }
 const partial=await run(fixture('public static async Task<int> Run(bool flag){ var p=Load(1); if(flag) await p; return 2; }'));
 assert.equal(partial.status,'ASYNC_PARTIAL',JSON.stringify(partial));
 assert.equal(partial.observation.calls[0].disposition,'STORED_UNRESOLVED');
 const rejected=await run(fixture('public static async Task<int> Run(){ await Task.Delay(1); return 2; }'));
 assert.equal(rejected.reason,'UNSUPPORTED_SOURCE');
});

test('Roslyn task evidence contributes only the scoped C# concurrency requirement',()=>{
 for(const language of languageRequirementTrace().languages){
  const row=language.requirements.find(r=>r.id==='LANG-11');
  const evidence=row.evidence.find(e=>e.profileId==='submitted-csharp-roslyn-task-semantics');
  assert.equal(Boolean(evidence),language.id==='csharp');
  if(evidence){assert.equal(row.status,'PARTIALLY_IMPLEMENTED');assert.equal(evidence.qualification,'PARTIAL');}
 }
});
