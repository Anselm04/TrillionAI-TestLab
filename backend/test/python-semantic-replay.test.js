import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdtemp,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {HcieSourceStore} from '../src/hcie-source-store.js';
import {createSemanticEvidenceBundle} from '../src/semantic-evidence.js';
import {createPythonSemanticReplay} from '../src/python-semantic-replay.js';

const hash=value=>createHash('sha256').update(value).digest('hex');
const digest=value=>hash(JSON.stringify(value));

// Controlled adapter records exercise the coordinator only. The paired VM
// executions use the real CPython guest in python-ast-vm-e2e.mjs.
async function fixture(t){
 const root=await mkdtemp(join(tmpdir(),'semantic-replay-'));
 t.after(()=>rm(root,{recursive:true,force:true}));
 const path='fixture.py',sourceBytes=Buffer.from('π = 1\nπ\n');
 const store=new HcieSourceStore(join(root,'store'));
 await writeFile(join(root,path),sourceBytes,{mode:0o400});
 const {sha256:sourceSha256,bytes}=await store.capture(join(root,path));
 const inventoryEntries=[{path,sha256:sourceSha256,bytes,status:'INDEXED',reason:null}];
 const revisionSha256=hash('revision');
 const inventoryDigest=hash(revisionSha256+'\n'+JSON.stringify(inventoryEntries[0])+'\n');
 const tenantId='tenant-one',runId='run-a',policySha256=hash('policy');
 const language='python',languageVersion='3.12.8';
 const toolchain={analyzerId:'testlab-python-ast',analyzerVersion:'0.1.0',analyzerSha256:hash('ast'),
  runtimeSha256:hash('runtime'),grammarId:'cpython-peg-python',grammarVersion:languageVersion,grammarSha256:hash('grammar')};
 const sourceFile={path,bytes,sourceSha256,language,languageVersion,frameworks:[],parseStatus:'PARSED',toolchain};
 const {analyzerSha256,runtimeSha256,grammarSha256}=toolchain;
 const parserEvidence={schemaVersion:1,revisionSha256,sourcePath:path,sourceSha256,language,languageVersion,
  analyzerSha256,runtimeSha256,grammarSha256,topLevelNodes:[
   {nodeId:digest([path,'Assign','Assign',0,6]),kind:'Assign',startByte:0,endByte:6,startLine:1,endLine:1},
   {nodeId:digest([path,'Expr','Expr',7,9]),kind:'Expr',startByte:7,endByte:9,startLine:2,endLine:2}
  ]};
 const semantic={
  symbols:[{symbolId:digest([path,'variable','π',0,2]),name:'π',kind:'variable',path,sourceSha256,startByte:0,endByte:2,
   startLine:1,endLine:1,scopeId:null,exported:true,visibilityBasis:'PYTHON_PUBLIC_NAME_CONVENTION'}],
  references:[{referenceId:digest([path,'NAME_READ','π',7,9]),name:'π',kind:'NAME_READ',path,sourceSha256,startByte:7,endByte:9,
   startLine:2,endLine:2,resolution:'UNRESOLVED',targetSymbolIds:[],unresolvedReason:'BINDING_NOT_EVALUATED'}],
  dependencies:[],completedCapabilities:['AST','SYMBOLS','REFERENCES','IMPORTS']
 };
 const base={tenantId,runId,revisionSha256,policySha256,inventoryDigest};
 const bundle=createSemanticEvidenceBundle({schemaVersion:3,...base,inventoryEntries,sourceFiles:[sourceFile],...semantic});
 const expected={...base,bundleSha256:bundle.bundleSha256};
 const observation={parserEvidence,sourceFile,executionReportId:'second',parseStatus:'PARSED',diagnostics:[],
  coverage:{truncated:false,astNodesVisited:7,topLevelNodes:2,symbols:1,references:1,dependencies:0},...semantic};
 const parserEvidenceSha256=digest(parserEvidence);
 const scope={revisionSha256,sourcePath:path,sourceSha256,parserEvidenceSha256};
 const request={scope,parserEvidence,parserEvidenceSha256};
 const options={bundle,expected,store,sourceBytes,reviewerId:'fixture-reviewer',original:{...observation,executionReportId:'first'},checkCapacity:async()=>true,
  async replay(input){
   assert.equal(input.path,path);
   assert.equal(input.revisionSha256,revisionSha256);
   assert.deepEqual(input.sourceBytes,sourceBytes);
   return structuredClone(observation);
  }};
 return {options,request,observation};
}

test('a matching second observation preserves unresolved references and requires the source store',async t=>{
 const {options,request}=await fixture(t);
 const verify=createPythonSemanticReplay(options);
 const outcome=await verify(request);
 assert.equal(outcome.accepted,true);
 assert.equal(outcome.replayReportId,'second');
 assert.equal(outcome.parserEvidenceSha256,request.parserEvidenceSha256);
 assert.equal(outcome.sourceReview.verifiedBytes,10);
 assert.equal(outcome.sourceReview.verifiedSymbols,1);
 assert.equal(outcome.sourceReview.verifiedReferences,1);
 assert.equal(outcome.sourceReview.coverage.unresolvedReferences,1);
 assert.equal(outcome.sourceReview.semanticCompletenessVerified,false);
 await rm(join(await options.store.root(),request.scope.sourceSha256));
 assert.deepEqual(await verify(request),{accepted:false});
});

test('scope mismatch, source replacement, cancellation and capacity loss do not authorize a replay',async t=>{
 const {request,options}=await fixture(t);
 let runs=0;
 options.replay=async()=>{runs++;throw Error('unexpected invocation');};
 for(const key of Object.keys(options.expected)){
  assert.throws(()=>createPythonSemanticReplay({...options,expected:{...options.expected,[key]:hash('other')}}),/scope/);
 }
 assert.throws(()=>createPythonSemanticReplay({...options,sourceBytes:Buffer.from('other')}),/scope/);
 const verify=createPythonSemanticReplay(options);
 for(const key of Object.keys(request.scope)){
  assert.deepEqual(await verify({...request,scope:{...request.scope,[key]:hash('other')}}),{accepted:false});
 }
 assert.deepEqual(await verify({...request,signal:AbortSignal.abort()}),{accepted:false});
 assert.deepEqual(await createPythonSemanticReplay({...options,checkCapacity:()=>false})(request),{accepted:false});
 assert.equal(runs,0);
});

test('report reuse, altered declarations, partial results and post-replay cancellation fail review',async t=>{
 const {request,options,observation}=await fixture(t);
 for(const mutate of [
  result=>{result.executionReportId='first';},
  result=>{result.coverage.truncated=true;},
  result=>{result.coverage.topLevelNodes=0;},
  result=>{result.coverage.references=9;},
  result=>{result.diagnostics.push({code:'SYNTAX_ERROR'});},
  result=>{result.coverage.astNodesVisited=-1;},
  result=>{result.parseStatus='PARTIAL';},
  result=>{result.parserEvidence.topLevelNodes[0].endLine++;},
  result=>{result.sourceFile.toolchain.grammarSha256=hash('other');},
  result=>{result.symbols=[];},
  result=>{result.references[0].resolution='RESOLVED';},
  result=>{delete result.dependencies;},
  (_,controller)=>controller.abort()
 ]){
  const controller=new AbortController();
  const verify=createPythonSemanticReplay({...options,async replay(){
   const changed=structuredClone(observation);
   mutate(changed,controller);
   return changed;
  }});
  assert.deepEqual(await verify({...request,signal:controller.signal}),{accepted:false});
 }
});

test('the first report must also be clean and internally consistent',async t=>{
 const {options}=await fixture(t);
 for(const change of [{diagnostics:[{code:'INVALID_SOURCE'}]},
  {coverage:{...options.original.coverage,dependencies:3}},{coverage:{...options.original.coverage,astNodesVisited:0}}]){
  assert.throws(()=>createPythonSemanticReplay({...options,original:{...options.original,...change}}),/Invalid Python observation/);
 }
});
