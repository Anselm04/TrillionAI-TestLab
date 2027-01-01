import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {test} from 'node:test';
import {extractJavaScriptDeclarations} from '../src/javascript-syntax.js';

const hash=value=>createHash('sha256').update(value).digest('hex');

test('extracts top-level declarations and imports without executing source',()=>{
 const source=[
  '#!/usr/bin/env node',
  'import value from "./value.js";',
  'const label = "function hidden() {}";',
  'export function add(left, right) {',
  '  if (left === null) throw new Error("not executed");',
  '  return left + right;',
  '}',
  'export class Box {}',
  'const answer = 40 + 2;',
  'async function load() { return answer; }',
  ''
 ].join('\n');
 const result=extractJavaScriptDeclarations(source,'src/sample.js');
 assert.equal(result.parseStatus,'PARSED');
 assert.equal(result.coverage.grammar,'BOUNDED_NOT_ECMA_262');
 assert.deepEqual(result.completedCapabilities,['DECLARATIONS','IMPORTS','DECLARATION_RANGES']);
 assert.deepEqual(result.dependencies.map(item=>item.specifier),['./value.js']);
 assert.deepEqual(result.symbols.map(item=>item.name),['label','add','Box','answer','load']);
 assert.equal(result.symbols.find(item=>item.name==='add').kind,'function');
 assert.ok(!result.symbols.some(item=>item.name==='hidden'));
 const add=result.topLevelNodes.find(node=>node.name==='add');
 assert.equal(source.slice(add.startByte,add.endByte).startsWith('export function add'),true);
 assert.equal(result.sourceSha256,hash(source));
});

test('rejects TypeScript, JSX, destructuring and statements outside the subset',()=>{
 const ts=extractJavaScriptDeclarations('export const value: number = 1;\n','src/app.ts');
 assert.equal(ts.parseStatus,'UNSUPPORTED');
 assert.equal(ts.symbols.length,0);
 const jsx=extractJavaScriptDeclarations('export function View(){ return null }\n','src/view.jsx');
 assert.equal(jsx.parseStatus,'UNSUPPORTED');
 const destructure=extractJavaScriptDeclarations('const {value} = source;\n','src/bad.js');
 assert.equal(destructure.parseStatus,'UNSUPPORTED');
 assert.equal(destructure.symbols.length,0);
 const call=extractJavaScriptDeclarations('value();\n','src/call.js');
 assert.equal(call.parseStatus,'UNSUPPORTED');
});

test('fails closed on unterminated strings and unsafe paths',()=>{
 const broken=extractJavaScriptDeclarations('const value = "open;\n','src/broken.js');
 assert.equal(broken.parseStatus,'FAILED');
 assert.equal(broken.symbols.length,0);
 assert.throws(()=>extractJavaScriptDeclarations('const value = 1;\n','../escape.js'));
 assert.throws(()=>extractJavaScriptDeclarations('const value = 1;\n','src/bad\n.js'));
});

test('worker parses stdin as data and does not execute it',()=>{
 const source='function stop(){ process.exit(9); }\n';
 const request=JSON.stringify({
  schemaVersion:1,path:'src/stop.js',revisionSha256:'a'.repeat(64),
  sourceSha256:hash(source),sourceBase64:Buffer.from(source).toString('base64')
 });
 const child=spawnSync(process.execPath,['tools/javascript-syntax-worker.mjs'],{
  cwd:new URL('..',import.meta.url),input:request,encoding:'utf8',timeout:5000
 });
 assert.equal(child.status,0,child.stderr);
 const result=JSON.parse(child.stdout);
 assert.equal(result.parseStatus,'PARSED');
 assert.equal(result.symbols[0].name,'stop');
 assert.equal(result.executed,false);
});
