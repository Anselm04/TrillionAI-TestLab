import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {test} from 'node:test';
import {createJavaScriptSyntaxAdapter} from '../src/javascript-syntax-adapter.js';
import {extractJavaScriptDeclarations} from '../src/javascript-syntax.js';

const hash=value=>createHash('sha256').update(value).digest('hex');
const workerPath='/opt/testlab/javascript-syntax-worker.mjs';

test('dispatches JavaScript source only through the isolated executor',async()=>{
 const sourceBytes=Buffer.from('import value from "./value.js";\nexport function add(){ return value; }\n');
 let request;
 const analyze=createJavaScriptSyntaxAdapter({execute:async options=>{
  request=options;
  const payload=JSON.parse(options.input.toString('utf8'));
  const parsed=extractJavaScriptDeclarations(Buffer.from(payload.sourceBase64,'base64').toString('utf8'),payload.path);
  return {exitCode:0,cleanupVerified:true,stdout:JSON.stringify({...parsed,revisionSha256:payload.revisionSha256,executed:false,analyzer:{analyzerSha256:'a'.repeat(64)}})};
 },workerPath});
 const result=await analyze({path:'src/sample.js',sourceBytes,revisionSha256:'b'.repeat(64)});
 assert.equal(request.command,'/usr/local/bin/node');
 assert.equal(request.network,'none');
 assert.equal(request.readOnlySource,true);
 assert.equal(request.noSecrets,true);
 assert.deepEqual(request.args,[workerPath]);
 assert.equal(result.parseStatus,'PARSED');
 assert.equal(result.executed,false);
 assert.equal(result.symbols[0].name,'add');
 assert.equal(result.sourceSha256,hash(sourceBytes));
});

test('refuses a relative worker path and an unverified executor',()=>{
 assert.throws(()=>createJavaScriptSyntaxAdapter({execute(){},workerPath:'worker.mjs'}));
 const analyze=createJavaScriptSyntaxAdapter({execute:async()=>({exitCode:0,cleanupVerified:false,stdout:'{}'}),workerPath});
 return assert.rejects(analyze({path:'src/sample.js',sourceBytes:Buffer.from('const value = 1;\n'),revisionSha256:'b'.repeat(64)}));
});
