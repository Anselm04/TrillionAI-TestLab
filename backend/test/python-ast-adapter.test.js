import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {test} from 'node:test';
import {createPythonAstAdapter} from '../src/python-ast-adapter.js';

const hash=value=>createHash('sha256').update(value).digest('hex');
const approvedToolchain={pythonVersion:'3.12.8',analyzerSha256:'a'.repeat(64),grammarSha256:'b'.repeat(64),runtimeSha256:'c'.repeat(64)};
const workerPath='/opt/testlab/python-ast-worker.py';
function output({path='src/example.py',sourceBytes=Buffer.from('x = 1\n'),revisionSha256='d'.repeat(64),parseStatus='PARSED'}={}){
 const sourceSha256=hash(sourceBytes);
 return {
  schemaVersion:1,status:parseStatus,parseStatus,sourcePath:path,sourceSha256,sourceBytes:sourceBytes.length,
  revisionSha256,language:'python',languageVersion:'3.12.8',
  analyzer:{analyzerId:'testlab-python-ast',analyzerVersion:'0.1.0',analyzerSha256:approvedToolchain.analyzerSha256,
   grammarId:'cpython-peg-python',grammarVersion:'3.12.8',grammarSha256:approvedToolchain.grammarSha256,runtimeSha256:approvedToolchain.runtimeSha256},
  runtime:{implementation:'CPython',version:'3.12.8',uid:1000,gid:1000,runtimeSha256:approvedToolchain.runtimeSha256},
  topLevelNodes:parseStatus==='PARSED'?[{nodeId:hash('node'),kind:'Assign',startByte:0,endByte:5,startLine:1,endLine:1}]:[],
  symbols:[],references:[],dependencies:[],completedCapabilities:parseStatus==='PARSED'?['AST']:[],
  diagnostics:[],coverage:{truncated:parseStatus==='PARTIAL'}
 };
}
function adapter(execute){return createPythonAstAdapter({execute,workerPath,approvedToolchain});}

test('dispatches only the pinned Python parser through the isolated executor',async()=>{
 const sourceBytes=Buffer.from('x = 1\n');
 let request;
 const parse=adapter(async options=>{
  request=options;
  const payload=JSON.parse(options.input.toString('utf8'));
  assert.equal(payload.path,'src/example.py');
  assert.equal(payload.sourceSha256,hash(sourceBytes));
  return {exitCode:0,stdout:JSON.stringify(output({sourceBytes})),cleanupVerified:true};
 });
 const result=await parse({path:'src/example.py',sourceBytes,revisionSha256:'d'.repeat(64)});
 assert.equal(request.command,'/usr/local/bin/python3');
 assert.deepEqual(request.args,['-I','-S','-B',workerPath]);
 assert.equal(request.network,'none');
 assert.equal(request.readOnlySource,true);
 assert.equal(request.noSecrets,true);
 assert.equal(result.parseStatus,'PARSED');
 assert.equal(result.parserEvidence.grammarSha256,approvedToolchain.grammarSha256);
 assert.equal(result.sourceFile.toolchain.analyzerSha256,approvedToolchain.analyzerSha256);
});

test('partial, failed and unsupported parses never produce grammar chunk evidence',async()=>{
 for(const parseStatus of ['PARTIAL','FAILED','UNSUPPORTED']){
  const parse=adapter(async()=>({exitCode:0,stdout:JSON.stringify(output({parseStatus})),cleanupVerified:true}));
  const result=await parse({path:'src/example.py',sourceBytes:Buffer.from('x = 1\n'),revisionSha256:'d'.repeat(64)});
  assert.equal(result.parseStatus,parseStatus);
  assert.equal(result.parserEvidence,null);
 }
});

test('keeps the original approved fingerprints across parser dispatch',async()=>{
 const toolchain={...approvedToolchain};
 const parse=createPythonAstAdapter({workerPath,approvedToolchain:toolchain,execute:async()=>{
  toolchain.runtimeSha256=hash('unapproved runtime');
  return {exitCode:0,stdout:JSON.stringify(output()),cleanupVerified:true};
 }});
 const result=await parse({path:'src/example.py',sourceBytes:Buffer.from('x = 1\n'),revisionSha256:'d'.repeat(64)});
 assert.equal(result.parserEvidence.runtimeSha256,approvedToolchain.runtimeSha256);
});

test('rejects unverified cleanup, changed toolchain and source substitution',async()=>{
 const sourceBytes=Buffer.from('x = 1\n');
 const unsafe=adapter(async()=>({exitCode:0,stdout:JSON.stringify(output({sourceBytes})),cleanupVerified:false}));
 await assert.rejects(unsafe({path:'src/example.py',sourceBytes,revisionSha256:'d'.repeat(64)}),/cleanup was not verified/);
 const wrong=adapter(async()=>({exitCode:0,stdout:JSON.stringify({...output({sourceBytes}),analyzer:{...output({sourceBytes}).analyzer,grammarSha256:'f'.repeat(64)}}),cleanupVerified:true}));
 await assert.rejects(wrong({path:'src/example.py',sourceBytes,revisionSha256:'d'.repeat(64)}),/approved toolchain and source/);
 const substituted=adapter(async()=>({exitCode:0,stdout:JSON.stringify(output({sourceBytes:Buffer.from('other')})),cleanupVerified:true}));
 await assert.rejects(substituted({path:'src/example.py',sourceBytes,revisionSha256:'d'.repeat(64)}),/approved toolchain and source/);
});

test('rejects unsafe paths, oversized input and unpinned runtime configuration',async()=>{
 const parse=adapter(async()=>({exitCode:0,stdout:JSON.stringify(output()),cleanupVerified:true}));
 await assert.rejects(parse({path:'../escape.py',sourceBytes:Buffer.from('x'),revisionSha256:'d'.repeat(64)}),/Invalid Python source scope/);
 await assert.rejects(parse({path:'src/example.py',sourceBytes:Buffer.alloc(8*1024*1024+1),revisionSha256:'d'.repeat(64)}),/byte budget/);
 assert.throws(()=>createPythonAstAdapter({execute:async()=>{},workerPath,approvedToolchain:{...approvedToolchain,pythonVersion:'latest'}}),/pinned Python AST adapter/);
});
