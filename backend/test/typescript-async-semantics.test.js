import assert from 'node:assert/strict';
import test from 'node:test';
import {createHash} from 'node:crypto';
import {observeSubmittedAsyncSemantics} from '../src/typescript-async-semantics.js';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),revisionSha256='a'.repeat(64);
const run=(source,path='fixture.ts')=>observeSubmittedAsyncSemantics({source,path,revisionSha256,sourceSha256:hash(source)});
test('actual TypeScript compiler attributes awaited, floating, returned and stored-then-awaited promise flow with byte spans',()=>{
 const source='// café\nasync function load(): Promise<number> { return 7; }\nasync function go(): Promise<number> {\n  await load();\n  load();\n  const p = load();\n  await p;\n  return load();\n}\n';
 const r=run(source);assert.equal(r.status,'ANALYZED',JSON.stringify(r));assert.equal(r.executed,false);
 assert.deepEqual(r.calls.map(c=>c.disposition),['AWAITED','FLOATING','STORED_AND_AWAITED','RETURNED']);
 for(const c of r.calls){
  assert.equal(c.callee,'load');assert.equal(c.kind,'SUBMITTED_PROMISE_CALL');assert.equal(c.promiseType,'Promise<number>');
  assert.equal(Buffer.from(source).subarray(c.callRange.startByte,c.callRange.endByte).toString(),'load()');
  assert.equal(Buffer.from(source).subarray(c.targetRange.startByte,c.targetRange.endByte).toString(),'load');
 }
 assert.equal(r.findings.filter(f=>f.code==='FLOATING_PROMISE').length,1);
 assert.deepEqual(run(source),r);
});
test('actual JavaScript compiler recognizes only pinned Promise.all as a joined aggregate',()=>{
 const source='async function load(){ return 7; }\nasync function go(){ const result = await Promise.all([load(),load()]); return result; }\n';
 const r=run(source,'fixture.js');assert.equal(r.status,'ANALYZED',JSON.stringify(r));
 const agg=r.calls.find(c=>c.kind==='PINNED_PROMISE_ALL');assert.ok(agg);assert.equal(agg.disposition,'AWAITED');
 const inner=r.calls.filter(c=>c.kind==='SUBMITTED_PROMISE_CALL');assert.equal(inner.length,2);assert.ok(inner.every(c=>c.disposition==='JOINED_BY_ALL'&&c.aggregateCallId===agg.id));
 assert.equal(r.findings.length,0);
 const floating=run('async function load(){ return 7; } async function go(){ Promise.all([load(),load()]); }','fixture.js');
 assert.equal(floating.status,'PARTIAL');assert.equal(floating.calls.find(c=>c.kind==='PINNED_PROMISE_ALL').disposition,'FLOATING');
 assert.ok(floating.calls.filter(c=>c.kind==='SUBMITTED_PROMISE_CALL').every(c=>c.disposition==='GROUPED_UNRESOLVED'));
 const shadow=run('async function go(Promise: {all(values: number[]): number}) { await Promise.all([1]); }');
 assert.ok(!shadow.calls?.some(c=>c.kind==='PINNED_PROMISE_ALL'));
});
test('unsupported source, compiler type errors, unknown stored consumers and changed identity cannot become an assurance verdict',()=>{
 const invalid=run('async function load(x: number): Promise<number>{return x;} async function go(){ await load(true); }');
 assert.equal(invalid.status,'COMPILER_REJECTED');assert.equal(invalid.calls.length,0);assert.ok(invalid.diagnostics.some(d=>d.code===2345));
 assert.equal(run('async function noCalls(){return 1;}').status,'PARTIAL');
 const pending=run('async function load(){return 7;} async function go(){const p=load();}');
 assert.equal(pending.status,'PARTIAL');assert.equal(pending.calls[0].disposition,'STORED_UNRESOLVED');
 for(const text of ["import {foo} from './remote'; async function a(){ await foo(); }","// @ts-nocheck\nasync function a(){ return 1; }","/// <reference path='elsewhere.ts' />\nasync function a(){return 1;}","const top=7; async function a(){return top;}"]){
  const r=run(text);assert.notEqual(r.status,'ANALYZED');assert.equal(r.executed,false);
 }
 assert.equal(observeSubmittedAsyncSemantics({source:'async function a(){return 1;}',path:'fixture.ts',revisionSha256,sourceSha256:'b'.repeat(64)}).status,'BLOCKED');
});
test('conditional reads and intervening control flow do not establish promise consumption',()=>{
 for(const body of ['const p=load(); if (flag) await p;', 'const p=load(); if (flag) return; await p;', 'const p=load(); async function later(){await p;}']){
  const r=run('async function load(){return 7;} async function go(flag:boolean){'+body+'}');
  assert.equal(r.status,'PARTIAL',JSON.stringify(r));assert.equal(r.calls[0].disposition,'STORED_UNRESOLVED');
 }
 const r=run('async function load(){return 7;} async function go(){const p=load(); return p;}');
 assert.equal(r.calls[0].disposition,'STORED_AND_RETURNED');
 assert.match(r.scope.compilerImplementationSha256,/^[a-f0-9]{64}$/);
});
test('async semantic observations qualify only scoped TypeScript and JavaScript concurrency cells',()=>{
 const matrix=languageRequirementTrace();
 for(const language of matrix.languages){
  const row=language.requirements.find(r=>r.id==='LANG-11');
  const p=row.evidence.find(e=>e.profileId==='submitted-ts-js-async-promise-semantics');
  assert.equal(Boolean(p),['typescript','javascript'].includes(language.id));
  if(p){assert.equal(row.status,'PARTIALLY_IMPLEMENTED');assert.equal(p.qualification,'PARTIAL');}
 }
});

test('registered independent-review adapter retains exact source and distinguishes findings from observations',async()=>{
 const adapter=sampleAssuranceAdapter('javascript-typescript-async-promises');
 for(const [body,status] of [['await load();','OBSERVED'],['load();','FLOATING_PROMISE'],['const p=load();','PARTIAL']]){
  const source=Buffer.from('async function load(){return 7;} async function go(){'+body+'}');
  const bound=adapter.bind({path:'fixture.ts',revisionSha256,source});
  const result=await adapter.observe(bound);
  assert.equal(result.status,status);
  assert.equal(result.sourceSha256,hash(source));
  assert.deepEqual(adapter.canonicalize(result,bound),result);
  assert.equal(adapter.canonicalize({...result,sourceSha256:'b'.repeat(64)},bound),null);
  assert.equal(adapter.canonicalize(result,{...bound,revisionSha256:'b'.repeat(64)}),null);
  assert.equal(adapter.passingStatuses.includes(status),status==='OBSERVED');
 }
});
