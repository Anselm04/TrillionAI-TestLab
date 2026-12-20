import assert from 'node:assert/strict';
import {test} from 'node:test';
import {typeCheckSubmittedWithES2022} from '../src/typescript-submitted-typecheck.js';
import {standardLibraryManifestSha256} from '../src/typescript-standard-library.js';
const check=source=>typeCheckSubmittedWithES2022([{path:'src/main.ts',source}]);

test('pinned ES2022 types model collections, promises, and array methods',()=>{
 const result=check('const items: number[] = [1,2]; const values = new Map<string, number>(); values.set("a",items.at(0)!); export const result: Promise<number> = Promise.resolve(values.get("a")!);');
 assert.equal(result.typeStatus,'CHECKED',JSON.stringify(result.diagnostics));
 assert.equal(result.coverage.omittedLibTypes,0);
 assert.equal(result.coverage.standardLibrary.manifestSha256,standardLibraryManifestSha256);
 assert.equal(result.executed,false);
 assert.equal(result.semanticAnalysis,'NOT_IMPLEMENTED');
});

test('reports standard-library misuse and missing DOM or Node declarations without guessing',()=>{
 for(const source of ['new Map<string,number>().set(1, "invalid");','export const x: number = [1,2].map(n=>String(n))[0];','export const x = document.body;','import {readFileSync} from "node:fs"; export const x = readFileSync("a");']){
  const result=check(source);
  assert.equal(result.typeStatus,'FAILED',source);
  assert.ok(result.diagnostics.length);
 }
});

test('explicit library additions, suppression and submitted module mismatches stay failed',()=>{
 const invalid=check('/// <reference lib="dom" />\nexport const x = 1;');
 assert.ok(invalid.diagnostics.some(d=>d.code===90002));
 assert.equal(check('// @ts-nocheck\nexport const x: number = "bad";').typeStatus,'FAILED');
 const mixed=typeCheckSubmittedWithES2022([
  {path:'src/lib.js',source:'/** @param {number[]} values */\nexport function first(values){return values.at(0);}'},
  {path:'src/app.ts',source:'import {first} from "./lib.js"; export const x = first(["bad"]);'},
 ]);
 assert.equal(mixed.typeStatus,'FAILED');
 assert.ok(mixed.diagnostics.some(d=>d.path==='src/app.ts'&&d.code===2322));
});
