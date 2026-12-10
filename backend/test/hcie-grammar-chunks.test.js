import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdtemp,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {HcieSourceStore} from '../src/hcie-source-store.js';
import {HcieChunkStore} from '../src/hcie-chunk-store.js';
import {describeGrammarSourceChunks} from '../src/hcie-grammar-chunks.js';

const hash=value=>createHash('sha256').update(value).digest('hex');
const revisionSha256='a'.repeat(64);
const reviewer={accepted:true,reviewerId:'independent-parser-reviewer',reviewerDefinitionSha256:'b'.repeat(64)};
async function fixture(t,data,nodes){
 const root=await mkdtemp(join(tmpdir(),'hcie-grammar-chunks-'));
 t.after(()=>rm(root,{recursive:true,force:true}));
 const path=join(root,'source');await writeFile(path,data);
 const store=new HcieSourceStore(join(root,'objects'));
 const captured=await store.capture(path);
 const entry={...captured,path:'src/source.ts',status:'INDEXED'};
 const parserEvidence={
  schemaVersion:1,revisionSha256,sourcePath:entry.path,sourceSha256:entry.sha256,
  language:'typescript',languageVersion:'5.9.3',analyzerSha256:'c'.repeat(64),
  runtimeSha256:'e'.repeat(64),grammarSha256:'d'.repeat(64),topLevelNodes:nodes
 };
 return {root,store,entry,revisionSha256,parserEvidence};
}
async function collect(options){
 const chunks=[];
 const report=await describeGrammarSourceChunks({...options,onChunk:async chunk=>chunks.push(chunk)});
 return {chunks,report};
}
function accept({parserEvidenceSha256}){return {...reviewer,parserEvidenceSha256};}

test('uses reviewed top-level AST boundaries and preserves exact source bytes',async t=>{
 const data=Buffer.from('const a = 1;\nfunction f() { return a; }\nconst b = 2;\n');
 const f=await fixture(t,data,[
  {nodeId:'n1',kind:'VariableStatement',startByte:0,endByte:12,startLine:1,endLine:1},
  {nodeId:'n2',kind:'FunctionDeclaration',startByte:13,endByte:39,startLine:2,endLine:2},
  {nodeId:'n3',kind:'VariableStatement',startByte:40,endByte:data.length,startLine:3,endLine:3}
 ]);
 const {chunks,report}=await collect({...f,maxChunkBytes:30,checkCapacity:async()=>true,verifyParserEvidence:async input=>accept(input)});
 assert.equal(report.partitioning,'GRAMMAR_AWARE_WITH_BOUNDED_BYTE_FALLBACK');
 assert.equal(report.grammarBoundaryChunks,3);
 assert.equal(report.byteFallbackChunks,0);
 assert.deepEqual(chunks.map(x=>x.partitionMode),['AST_BOUNDARY','AST_BOUNDARY','AST_BOUNDARY']);
 let offset=0,bytes=[];
 for(const chunk of chunks){
  assert.equal(chunk.startByte,offset);assert.ok(chunk.endByte-chunk.startByte<=30);
  assert.equal(chunk.parserEvidenceSha256,report.parserEvidenceSha256);
  bytes.push(data.subarray(chunk.startByte,chunk.endByte));offset=chunk.endByte;
 }
 assert.equal(offset,data.length);assert.deepEqual(Buffer.concat(bytes),data);
});

test('oversized syntax nodes use bounded byte fallback without hiding the split',async t=>{
 const data=Buffer.from('x'.repeat(50));
 const f=await fixture(t,data,[{nodeId:'large',kind:'FunctionDeclaration',startByte:0,endByte:50,startLine:1,endLine:1}]);
 const {chunks,report}=await collect({...f,maxChunkBytes:16,checkCapacity:async()=>true,verifyParserEvidence:async input=>accept(input)});
 assert.deepEqual(chunks.map(x=>x.partitionMode),['BYTE_FALLBACK','BYTE_FALLBACK','BYTE_FALLBACK','AST_BOUNDARY']);
 assert.deepEqual(chunks.map(x=>x.endByte-x.startByte),[16,16,16,2]);
 assert.equal(report.byteFallbackChunks,3);
 assert.equal(report.grammarBoundaryChunks,1);
});

test('files without parser boundaries remain bounded and explicitly fall back',async t=>{
 const data=Buffer.from('0123456789');
 const f=await fixture(t,data,[]);
 const {chunks,report}=await collect({...f,maxChunkBytes:4,checkCapacity:async()=>true,verifyParserEvidence:async input=>accept(input)});
 assert.deepEqual(chunks.map(x=>x.partitionMode),['BYTE_FALLBACK','BYTE_FALLBACK','BYTE_FALLBACK']);
 assert.equal(report.byteFallbackChunks,3);
});

test('the forward boundary cursor preserves coverage and enforces the chunk budget',async t=>{
 const count=2048;
 const data=Buffer.from('abc'.repeat(count));
 const nodes=Array.from({length:count},(_,index)=>({
  nodeId:'node-'+index,kind:'Declaration',startByte:index*3+2,endByte:index*3+3,startLine:1,endLine:1
 }));
 const f=await fixture(t,data,nodes);
 const options={...f,maxChunkBytes:2,checkCapacity:async()=>true,verifyParserEvidence:accept};
 const {chunks,report}=await collect({...options,maxChunks:count*2});
 assert.equal(report.grammarBoundaryChunks,count);
 assert.equal(report.byteFallbackChunks,count);
 let offset=0;
 for(const [index,chunk] of chunks.entries()){
  const fallback=index%2===0;
  assert.equal(chunk.startByte,offset);
  assert.equal(chunk.partitionMode,fallback?'BYTE_FALLBACK':'AST_BOUNDARY');
  offset+=fallback?2:1;
  assert.equal(chunk.endByte,offset);
 }
 assert.equal(offset,data.length);
 await assert.rejects(collect({...options,maxChunks:count*2-1}),/CHUNK_BUDGET/);
});

test('uses the source and provenance snapshots that were accepted by the reviewer',async t=>{
 const data=Buffer.from('const a = 1;');
 const f=await fixture(t,data,[
  {nodeId:'declaration',kind:'VariableStatement',startByte:0,endByte:data.length,startLine:1,endLine:1}
 ]);
 const originalEntry={...f.entry};
 const originalEvidence={...f.parserEvidence};
 let mutableReview;
 const {chunks,report}=await collect({
  ...f,
  checkCapacity:async()=>{
   if(mutableReview){
    mutableReview.reviewerId='changed-reviewer';
    mutableReview.reviewerDefinitionSha256=hash('changed definition');
   }
   return true;
  },
  verifyParserEvidence:async input=>{
   assert.equal(input.scope.sourcePath,originalEntry.path);
   assert.equal(input.scope.sourceSha256,originalEntry.sha256);
   assert.equal(Object.isFrozen(input.parserEvidence.topLevelNodes[0]),true);
   assert.equal(hash(JSON.stringify(input.parserEvidence)),input.parserEvidenceSha256);
   f.entry.path='different-source.ts';
   f.entry.sha256=hash('different content');
   f.entry.bytes=0;
   f.parserEvidence.language='javascript';
   f.parserEvidence.languageVersion='changed-version';
   f.parserEvidence.grammarSha256=hash('different grammar');
   f.parserEvidence.runtimeSha256=hash('different runtime');
   f.parserEvidence.topLevelNodes[0].endByte=1;
   mutableReview=accept(input);
   return mutableReview;
  }
 });
 assert.equal(report.sourcePath,originalEntry.path);
 assert.equal(report.sourceHash,originalEntry.sha256);
 assert.equal(report.bytes,originalEntry.bytes);
 assert.equal(report.grammarSha256,originalEvidence.grammarSha256);
 assert.equal(chunks.length,1);
 const [chunk]=chunks;
 assert.equal(chunk.endByte,data.length);
 assert.equal(chunk.grammarSha256,originalEvidence.grammarSha256);
 assert.equal(chunk.runtimeSha256,originalEvidence.runtimeSha256);
 assert.equal(chunk.language,originalEvidence.language);
 assert.equal(chunk.languageVersion,originalEvidence.languageVersion);
 assert.equal(chunk.parserReviewerId,reviewer.reviewerId);
 assert.equal(chunk.parserReviewerDefinitionSha256,reviewer.reviewerDefinitionSha256);
});

test('stops before review or source access when capacity is unavailable',async t=>{
 const f=await fixture(t,Buffer.from('abc'),[]);
 const store={root:()=>assert.fail('Source access while paused')};
 await assert.rejects(collect({
  ...f,store,checkCapacity:async()=>false,verifyParserEvidence:()=>assert.fail('Review while paused')
 }),/GRAMMAR_CHUNKING_PAUSED/);
});

test('rejects mismatched source, overlapping AST nodes and unreviewed parser evidence',async t=>{
 const f=await fixture(t,Buffer.from('abcdefghijklmnop'),[
  {nodeId:'a',kind:'FunctionDeclaration',startByte:0,endByte:10,startLine:1,endLine:1},
  {nodeId:'b',kind:'FunctionDeclaration',startByte:9,endByte:16,startLine:1,endLine:1}
 ]);
 await assert.rejects(collect({...f,checkCapacity:async()=>true,verifyParserEvidence:async input=>accept(input)}),/overlapping top-level grammar node/);
 const g=await fixture(t,Buffer.from('abcdefghijklmnop'),[]);
 g.parserEvidence.sourceSha256='f'.repeat(64);
 await assert.rejects(collect({...g,checkCapacity:async()=>true,verifyParserEvidence:async input=>accept(input)}),/does not match immutable source scope/);
 const h=await fixture(t,Buffer.from('abcdefghijklmnop'),[]);
 await assert.rejects(collect({...h,checkCapacity:async()=>true,verifyParserEvidence:async()=>({...reviewer,accepted:false})}),/review rejected/);
});

test('integrates grammar descriptors into the durable HCIE chunk store',async t=>{
 const data=Buffer.from('const a = 1;\nfunction f() { return a; }\nconst b = 2;\n');
 const f=await fixture(t,data,[
  {nodeId:'n1',kind:'VariableStatement',startByte:0,endByte:12,startLine:1,endLine:1},
  {nodeId:'n2',kind:'FunctionDeclaration',startByte:13,endByte:39,startLine:2,endLine:2},
  {nodeId:'n3',kind:'VariableStatement',startByte:40,endByte:data.length,startLine:3,endLine:4}
 ]);
 const chunks=new HcieChunkStore(join(f.root,'chunks.sqlite'),{revisionSha256});
 t.after(()=>chunks.close());
 const report=await chunks.index({
  store:f.store,entry:f.entry,maxChunkBytes:30,parserEvidence:f.parserEvidence,
  verifyParserEvidence:async input=>accept(input),checkCapacity:async()=>true
 });
 assert.equal(report.grammarBoundaryChunks,3);
 const page=chunks.page({path:f.entry.path,after:-1,limit:10});
 assert.equal(page.entries.length,3);
 assert.ok(page.entries.every(chunk=>chunk.partitionMode==='AST_BOUNDARY'));
});

test('sealed chunk manifests reject changed grammar provenance for identical source bytes',async t=>{
 const data=Buffer.from('const answer = 42;\n');
 const f=await fixture(t,data,[{nodeId:'decl',kind:'VariableStatement',startByte:0,endByte:data.length,startLine:1,endLine:2}]);
 const chunks=new HcieChunkStore(join(f.root,'chunks.sqlite'),{revisionSha256});
 t.after(()=>chunks.close());
 const options={store:f.store,entry:f.entry,maxChunkBytes:64,checkCapacity:async()=>true,verifyParserEvidence:async input=>accept(input)};
 await chunks.index({...options,parserEvidence:f.parserEvidence});
 const changed={...f.parserEvidence,grammarSha256:'e'.repeat(64)};
 await assert.rejects(chunks.index({...options,parserEvidence:changed}),/Conflicting stored chunk/);
});

test('empty source remains valid with a reviewed empty syntax tree',async t=>{
 const f=await fixture(t,Buffer.alloc(0),[]);
 const {chunks,report}=await collect({...f,checkCapacity:async()=>true,verifyParserEvidence:async input=>accept(input)});
 assert.equal(chunks.length,0);assert.equal(report.chunkCount,0);
});

test('preserves sealed grammar chunks written before runtime fingerprints were recorded',async t=>{
 const data=Buffer.from('const answer = 42;');
 const f=await fixture(t,data,[
  {nodeId:'decl',kind:'VariableStatement',startByte:0,endByte:data.length,startLine:1,endLine:1}
 ]);
 const {runtimeSha256,...legacyEvidence}=f.parserEvidence;
 const dbPath=join(f.root,'chunks.sqlite');
 const options={store:f.store,entry:f.entry,verifyParserEvidence:accept,checkCapacity:async()=>true};
 const original=new HcieChunkStore(dbPath,{revisionSha256});
 try{await original.index({...options,parserEvidence:legacyEvidence});}
 finally{original.close();}
 const reopened=new HcieChunkStore(dbPath,{revisionSha256});
 try{
  const page=reopened.page({path:f.entry.path});
  assert.equal(page.entries.length,1);
  assert.equal(Object.hasOwn(page.entries[0],'runtimeSha256'),false);
  await assert.rejects(reopened.index({...options,parserEvidence:{...legacyEvidence,runtimeSha256}}),/Conflicting stored chunk/);
 }finally{reopened.close();}
});
