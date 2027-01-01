import test from 'node:test';
import assert from 'node:assert/strict';
import {resolveSubmittedJavaScriptAndTypeScriptBindings} from '../src/typescript-submitted-typecheck.js';
import {summarizeSubmittedJavaScriptAndTypeScriptProgram} from '../src/typescript-submitted-program.js';

const scan=(source,path='spec.ts')=>resolveSubmittedJavaScriptAndTypeScriptBindings([{path,source}]).testDiscovery;

for (const path of ['spec.ts','spec.mjs']) test('bound imports, namespaces and byte ranges in '+path,()=>{
 const source=`// 未実行
import check, {describe as group} from 'node:test';
import * as vi from 'vitest';
import {it as run} from '@jest/globals';
import {test as browser} from '@playwright/test';
import {it as unit} from 'mocha';
group('suite',()=>{check("one",()=>{}); vi.test(name,()=>{});});
run('two',()=>{}); browser('three',()=>{}); unit('four',()=>{});
function shadow(check,vi){ check('no'); vi.test('no'); }`;
 const program=summarizeSubmittedJavaScriptAndTypeScriptProgram([{path,source}]);
 const result=program.symbols.testDiscovery;
 assert.equal(result.status,'SCANNED');
 assert.equal(program.status,'UNRESOLVED_REMAINS');
 assert.equal(result.executed,false);
 const calls=result.files[0].calls;
 assert.deepEqual(calls.map(c=>[c.module,c.api]),[
   ['node:test','describe'],['node:test','test'],['vitest','test'],['@jest/globals','it'],
   ['@playwright/test','test'],['mocha','it']]);
 assert.equal(calls[0].kind,'SUITE');
 assert.equal(calls[2].titleKind,'DYNAMIC_OR_OMITTED');
 assert.deepEqual(calls.map(c=>Buffer.from(source).subarray(c.startByte,c.endByte).toString()),[
   'group(\'suite\',()=>{check("one",()=>{}); vi.test(name,()=>{});})',
   'check("one",()=>{})','vi.test(name,()=>{})',"run('two',()=>{})",
   "browser('three',()=>{})","unit('four',()=>{})"]);
 assert.doesNotMatch(JSON.stringify(result),/three|suite'|未実行/);
});

test('type-only imports, lookalike modules, local bindings and comments do not imply test calls',()=>{
 const source=`import type {test} from 'vitest'; import {it} from 'mocha-local';
 import {type describe, test as other} from 'node:test';
 // other("not code");
 test('no'); describe('no'); it('no'); other.skip('no'); other?.('no');`;
 assert.deepEqual(scan(source).files[0].calls,[]);
 const submitted=[{path:'a.ts',source:"import {test} from 'vitest';test('no')"},
  {path:'custom.ts',source:'export function test(){}'}];
 const result=resolveSubmittedJavaScriptAndTypeScriptBindings(submitted,{vitest:'custom.ts'});
 assert.ok(result.testDiscovery.files.every(f=>!f.calls.length));
});

test('missing grammar coverage and over-budget calls stay explicit',()=>{
 for (const input of [scan('const = ;'),scan('','bad.tsx'),scan('declare const test: any;','schema.d.ts')]){
  assert.equal(input.status,'INCOMPLETE');
  assert.equal(input.files[0].status,'UNASSESSED');
 }
 const result=scan("import test from 'node:test';"+"test('case');".repeat(257));
 assert.equal(result.status,'TRUNCATED');
 assert.deepEqual(result.files,[]);
});

test('discovery truncation has an exact boundary and cannot turn unresolved imports into executed coverage',()=>{
 const source="import test from 'node:test';"+"test('case');".repeat(256);
 const report=resolveSubmittedJavaScriptAndTypeScriptBindings([{path:'example.ts',source}]);
 assert.equal(report.testDiscovery.files[0].calls.length,256);
 assert.equal(report.testDiscovery.runtimeCoverage,'NOT_MEASURED');
 assert.equal(report.typeCheck.typeStatus,'FAILED');
 assert.equal(report.executed,false);
});

test('quoted star names do not create namespaces and duplicate imports have no authoritative binding',()=>{
 const quoted=scan('import {"*" as m} from "vitest"; m.test("no");');
 assert.deepEqual(quoted.files[0].calls,[]);
 for (const prefix of [
   'import {test} from "vitest"; import {it as test} from "mocha";',
   'import test from "node:test"; import {test} from "other";',
   'import * as test from "vitest"; import * as test from "vitest";',
   'import {test} from "vitest"; import test = require("other");',
 ]) {
   const result=scan(prefix+' test("no"); test.it("no");');
   assert.equal(result.status,'INCOMPLETE');
   assert.deepEqual(result.files,[{path:'spec.ts',status:'UNASSESSED',calls:[]}]);
 }
});

test('unassessed dialects and binary text cannot contribute discovered tests',()=>{
 for (const [path,body] of [
   ['spec.ts','/* \0 */ test("no")'],
   ['spec.js','const el=<p>{test("no")}</p>'],
   ['spec.js','test("no"); const el=<Box/>'],
   ['spec.mjs','test("no"); const el=<>text</>'],
 ]) {
   const result=scan('import {test} from "vitest"; '+body,path);
   assert.equal(result.status,'INCOMPLETE');
   assert.deepEqual(result.files,[{path,status:'UNASSESSED',calls:[]}]);
 }
});

test('an unassessed file keeps the mixed-program verdict open even without unresolved dependencies',()=>{
 for (const [path,source] of [
   ['types.d.ts','export declare const a: number;'],
   ['spec.ts','export const a=1; //\0'],
   ['spec.js','export const a="\ud800"'],
 ]) {
   const report=summarizeSubmittedJavaScriptAndTypeScriptProgram([{path,source}]);
   assert.equal(report.symbols.testDiscovery.status,'INCOMPLETE');
   assert.equal(report.status,'UNRESOLVED_REMAINS');
 }
});
