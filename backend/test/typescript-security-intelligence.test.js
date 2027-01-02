import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {observeClosedScriptSecurity} from '../src/typescript-security-intelligence.js';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const digest=v=>createHash('sha256').update(v).digest('hex'),revisionSha256='a'.repeat(64);
const run=(source,path='fixture.ts')=>observeClosedScriptSecurity({source,path,revisionSha256,sourceSha256:digest(source)});
test('actual TypeScript compiler binds code-execution sinks and parameter-derived string data flow',()=>{
 const source='// café\nfunction inspect(input: string){ const v=input; const expression=v+" "; eval(expression); new Function(input); eval("1+1"); }';
 const r=run(source);
 assert.equal(r.status,'FINDINGS_OBSERVED',JSON.stringify(r));assert.equal(r.executedCustomerSource,false);
 assert.deepEqual(r.findings.map(f=>[f.sink,f.origin]),[['EVAL','PARAMETER_DERIVED'],['FUNCTION_CONSTRUCTOR','PARAMETER_DERIVED'],['EVAL','LITERAL']]);
 for(const f of r.findings){
  assert.ok(Buffer.from(source).subarray(f.range.startByte,f.range.endByte).length>0);
  assert.ok(f.compilerDeclaration.startsWith('lib.'));
 }
 assert.equal(Buffer.from(source).subarray(r.findings[0].inputRange.startByte,r.findings[0].inputRange.endByte).toString(),'expression');
 assert.deepEqual(run(source),r);
});
test('actual JavaScript type checker attributes JSDoc parameter and does not mistake a shadowed Function for native constructor',()=>{
 const js='/** @param {string} input */\nfunction inspect(input){ const expression=input+" "; eval(expression); }';
 const r=run(js,'fixture.js');assert.equal(r.status,'FINDINGS_OBSERVED',JSON.stringify(r));assert.equal(r.findings[0].origin,'PARAMETER_DERIVED');
 const shadow=run('function inspect(input: string, Function: (v: string)=>string){ Function(input); }');
 assert.equal(shadow.status,'PARTIAL',JSON.stringify(shadow));assert.equal(shadow.findings.length,0);
});
test('unknown aliases and branch scopes are not reported safe; native compiler type error and admission controls',()=>{
 const alias=run('function inspect(input: string){const execute=eval; execute(input);}');
 assert.equal(alias.status,'PARTIAL',JSON.stringify(alias));
 const branch=run('function inspect(input: string){if(input.length>0){eval(input);}}');
 assert.equal(branch.status,'PARTIAL');
 const rejected=run('function inspect(input: number){new Function(input);}');
 assert.equal(rejected.status,'COMPILER_REJECTED');
 const clean=run('function inspect(input: string){const local=input+" "; return local;}');
 assert.equal(clean.status,'NO_FINDINGS_OBSERVED',JSON.stringify(clean));assert.equal(clean.securityProved,false);
 assert.equal(run('import {x} from "./other"; function f(){ return x;}').status,'BLOCKED');
 assert.equal(run('// @ts-nocheck\nfunction f(){eval("1+1");}').status,'BLOCKED');
 assert.equal(observeClosedScriptSecurity({source:'function f(){}',path:'fixture.ts',revisionSha256,sourceSha256:'b'.repeat(64)}).status,'BLOCKED');
});

test('registered source/compiler-bound review adapter separates findings, unresolved and no-findings without a safety verdict',async()=>{
 const adapter=sampleAssuranceAdapter('javascript-typescript-security');
 for(const [text,status] of [
  ['function inspect(input:string){const local=input+" ";return local;}','NO_FINDINGS_OBSERVED'],
  ['function inspect(input:string){eval(input);}','FINDINGS_OBSERVED'],
  ['function inspect(input:string){const handle=eval;handle(input);}','PARTIAL'],
 ]){
  const source=Buffer.from(text),bound=adapter.bind({path:'fixture.ts',revisionSha256,source}),report=await adapter.observe(bound);
  assert.equal(report.status,status);assert.equal(report.securityProved,false);
  assert.deepEqual(adapter.canonicalize(report,bound),report);
  assert.equal(adapter.canonicalize({...report,sourceSha256:'b'.repeat(64)},bound),null);
  assert.equal(adapter.passingStatuses.includes(status),status==='NO_FINDINGS_OBSERVED');
 }
});
test('actual dynamic-code observations advance only scoped JavaScript/TypeScript vulnerability requirements',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){
  const p=row.evidence.find(e=>e.profileId==='submitted-js-ts-native-dynamic-code-security');
  assert.equal(Boolean(p),['javascript','typescript'].includes(l.id)&&row.id==='LANG-13');
  if(p){assert.equal(row.status,'PARTIALLY_IMPLEMENTED');assert.equal(p.qualification,'PARTIAL');}
 }
});
