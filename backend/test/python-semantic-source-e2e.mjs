// This is a controlled host fixture. The VM integration exercises isolated
// parsing and a second guest invocation. Neither path executes the source.
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {mkdtemp,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {reviewPythonImports} from '../src/python-import-review.js';
import {createPythonSemanticReplay} from '../src/python-semantic-replay.js';
import {describeGrammarSourceChunks} from '../src/hcie-grammar-chunks.js';
import {HcieSourceStore} from '../src/hcie-source-store.js';
import {createSemanticEvidenceBundle} from '../src/semantic-evidence.js';
import {reviewSemanticSources} from '../src/semantic-source-review.js';

const hash=data=>createHash('sha256').update(data).digest('hex');
const executable=process.argv[2];
assert.ok(executable&&process.argv.length===3);
const worker=fileURLToPath(new URL('../tools/python-ast-worker.py',import.meta.url));

// Each controlled parser invocation gets its own host identity, separate from VM evidence.
let invocation=0;
function parseFixture(path,bytes,revisionSha256){
 const request={schemaVersion:1,path,sourceSha256:hash(bytes),revisionSha256,sourceBase64:bytes.toString('base64')};
 const child=spawnSync(executable,['-I','-B',worker],{input:JSON.stringify(request),
  timeout:15000,maxBuffer:384*1024,encoding:'utf8'});
 assert.ifError(child.error);
 assert.equal(child.status,0,child.stderr);
 const result=JSON.parse(child.stdout);
 assert.equal(result.parseStatus,'PARSED');
 assert.equal(result.languageVersion,'3.12.8');
 assert.equal(result.sourcePath,path);
 assert.equal(result.sourceSha256,request.sourceSha256);
 assert.equal(result.revisionSha256,revisionSha256);
 // Mirror the toolchain projection in python-ast-adapter.js.
 const {analyzerId,analyzerVersion,analyzerSha256,runtimeSha256,grammarId,grammarVersion,grammarSha256}=result.analyzer;
 const {topLevelNodes,language,languageVersion,sourcePath,sourceSha256,
  parseStatus,coverage,diagnostics,symbols,references,dependencies,completedCapabilities}=result;
 const parserEvidence={schemaVersion:1,revisionSha256,sourcePath,sourceSha256,language,
  languageVersion,analyzerSha256,runtimeSha256,grammarSha256,topLevelNodes};
 const sourceFile={path,bytes:bytes.length,sourceSha256,language,languageVersion,
  frameworks:[],parseStatus,toolchain:{analyzerId,analyzerVersion,analyzerSha256,runtimeSha256,
   grammarId,grammarVersion,grammarSha256}};
 return {executionReportId:'host-parser-'+(++invocation),parserEvidence,sourceFile,parseStatus,
  coverage,diagnostics,symbols,references,dependencies,completedCapabilities};
}

const root=await mkdtemp(join(tmpdir(),'testlab-python-evidence-'));
const store=new HcieSourceStore(join(root,'store'));
async function fixture(runId,sources){
 const revisionSha256=hash(JSON.stringify(sources));
 const inventoryEntries=[];
 const observations=[];
 for(const [path,source] of Object.entries(sources)){
  const bytes=Buffer.from(source);
  const file=join(root,runId+'-'+inventoryEntries.length+'.py');
  await writeFile(file,bytes,{mode:0o400});
  const captured=await store.capture(file);
  inventoryEntries.push({path,sha256:captured.sha256,bytes:captured.bytes,status:'INDEXED',reason:null});
  observations.push(parseFixture(path,bytes,revisionSha256));
 }
 const inventoryDigest=hash(revisionSha256+'\n'+inventoryEntries.map(entry=>JSON.stringify(entry)+'\n').join(''));
 const context={tenantId:'fixture-tenant',runId,revisionSha256,
  policySha256:hash('reviewed-physical-ranges-v1'),inventoryDigest};
 const {completedCapabilities}=observations[0];
 for(const file of observations)assert.deepEqual(file.completedCapabilities,completedCapabilities);
 const input={schemaVersion:3,...context,inventoryEntries,completedCapabilities,
  sourceFiles:observations.map(file=>file.sourceFile),
  symbols:observations.flatMap(file=>file.symbols),
  references:observations.flatMap(file=>file.references),
  dependencies:observations.flatMap(file=>file.dependencies)};
 const bundle=createSemanticEvidenceBundle(input);
 const replayed=[];
 const replay=async({path,sourceBytes,revisionSha256:revision})=>{
  assert.equal(revision,revisionSha256);
  assert.deepEqual(sourceBytes,Buffer.from(sources[path]));
  replayed.push(path);
  return parseFixture(path,sourceBytes,revision);
 };
 const config={expected:{...context,bundleSha256:bundle.bundleSha256},observations,bundle,store,
  reviewerId:'local-structural-check',checkCapacity:()=>true,replay};
 return {input,config,replayed};
}

try{
 const path='src/π example.py';
 const sources=[
  'import math\nfrom helpers import choose as hint\nVALUE = 3\ndef add(a: int, b: int) -> int:\n    return a + b\n',
  'from helpers import choose as hint\nfrom helpers import alternate as fallback\nvalue = hint(fallback)\n',
  'π = 4\r\nclass Δ:\r\n    async def value(self, x: int):\r\n        return π + x\r\n',
 ];
 for(const [ordinal,source] of sources.entries()){
  const {input,config}=await fixture('host-'+ordinal,{[path]:source});
  const {inventoryEntries,revisionSha256,dependencies,references}=input;
  const {bundle,expected,replay,observations:[original]}=config;
  const check=bundle=>reviewSemanticSources({bundle,store,expected:{...expected,bundleSha256:bundle.bundleSha256}});
  const report=await check(bundle);
  const single={...config,original,sourceBytes:Buffer.from(source)};
  const partition={store,entry:inventoryEntries[0],revisionSha256,parserEvidence:original.parserEvidence,
   checkCapacity:()=>true,onChunk:async()=>{}};
  const chunks=await describeGrammarSourceChunks({...partition,verifyParserEvidence:createPythonSemanticReplay(single)});
  assert.equal(chunks.status,'CHUNKS_VERIFIED');
  assert.ok(chunks.grammarBoundaryChunks>0);
  assert.equal(chunks.analysisComplete,false);
  assert.equal(report.status,'SOURCE_RANGES_VERIFIED');
  assert.equal(report.verifiedFiles,1);
  assert.equal(report.verifiedPythonImports,dependencies.length);
  if(ordinal===1){
   assert.equal(dependencies.length,2);
   const changed=structuredClone(input);
   changed.dependencies[0].importedMembers[0].alias='forged';
   assert.notEqual(createSemanticEvidenceBundle(changed).bundleSha256,report.bundleSha256);
   const mismatch=createPythonSemanticReplay({...single,replay:async scope=>({
    ...await replay(scope),dependencies:changed.dependencies
   })});
   await assert.rejects(describeGrammarSourceChunks({...partition,verifyParserEvidence:mismatch}),/review rejected/);
  }
  assert.ok(report.verifiedSymbols>0&&report.verifiedReferences>0);
  assert.equal(report.coverage.unresolvedReferences,references.length);
  assert.equal(report.semanticCompletenessVerified,false);
  const altered=structuredClone(input);
  altered.references[0].startLine++;
  altered.references[0].endLine++;
  await assert.rejects(check(createSemanticEvidenceBundle(altered)),/PHYSICAL_LINE_MISMATCH/);
 }
 console.log('Reviewed CPython source ranges and rejected rehashed line drift in all fixtures');

 const client='from provider import choose as first\nfrom provider import choose as second\nvalue = first(second)\n';
 const before=await fixture('host-before',{'client.py':client,'provider.py':'def choose(x):\n    return x\n'});
 const [originalClient,provider]=before.config.observations;
 const choose=provider.symbols.find(symbol=>symbol.name==='choose'&&symbol.kind==='function');
 assert.ok(choose);
 const ids=originalClient.dependencies.map(edge=>edge.dependencyId);
 assert.equal(ids.length,2);
 assert.notEqual(ids[0],ids[1]);

 async function checkMembers({config,replayed},status,symbolId){
  const report=await reviewPythonImports(config);
  assert.equal(report.status,'DECLARATION_CANDIDATES_REVIEWED');
  assert.equal(report.executed,false);
  assert.equal(report.runtimeResolution,'NOT_EVALUATED');
  assert.equal(report.revisionSha256,config.expected.revisionSha256);
  assert.equal(report.sourceReview.bundleSha256,config.expected.bundleSha256);
  assert.equal(report.sourceReview.verifiedPythonImports,2);
  assert.deepEqual(replayed.sort(),['client.py','provider.py']);
  assert.equal(report.members.length,2);
  for(const [index,alias] of ['first','second'].entries()){
   const member=report.members.find(row=>row.dependencyId===ids[index]);
   assert.ok(member);
   assert.equal(member.fromPath,'client.py');
   assert.equal(member.toPath,'provider.py');
   assert.equal(member.name,'choose');
   assert.equal(member.localName,alias);
   const {startByte,endByte,startLine,endLine}=originalClient.dependencies[index];
   assert.deepEqual(member.range,{startByte,endByte,startLine,endLine});
   assert.equal(member.status,status);
   assert.equal(member.symbolId,symbolId);
  }
 }
 await checkMembers(before,'DECLARATION_CANDIDATE',choose.symbolId);

 // The client bytes and import IDs are unchanged, but its old observation belongs to another revision.
 const after=await fixture('host-after',{'client.py':client,'provider.py':'def other(x):\n    return x\n'});
 const [newClient,newProvider]=after.config.observations;
 assert.equal(newClient.sourceFile.sourceSha256,originalClient.sourceFile.sourceSha256);
 assert.notEqual(newClient.parserEvidence.revisionSha256,originalClient.parserEvidence.revisionSha256);
 const stale=await reviewPythonImports({...after.config,observations:[originalClient,newProvider]});
 assert.equal(stale.status,'INCOMPLETE');
 assert.deepEqual(stale.members,[]);
 assert.deepEqual(after.replayed,[]);
 await checkMembers(after,'NO_DIRECT_DECLARATION',null);
 console.log('Reviewed two aliased imports and rejected stale client evidence after a provider rename');

 const grouped=await fixture('host-grouped',{
  'client.py':'from provider import (\n    choose as first,\n    choose as second,\n)\n',
  'provider.py':'def choose(x):\n    return x\n'
 });
 const combined=await reviewPythonImports(grouped.config);
 assert.equal(combined.status,'DECLARATION_CANDIDATES_REVIEWED');
 assert.equal(combined.sourceReview.verifiedPythonImports,1);
 assert.deepEqual(combined.members.map(row=>[row.memberIndex,row.localName,row.status]),[
  [0,'first','DECLARATION_CANDIDATE'],[1,'second','DECLARATION_CANDIDATE']
 ]);
 assert.equal(combined.members[0].dependencyId,combined.members[1].dependencyId);
 assert.deepEqual(combined.members[0].range,combined.members[1].range);
 assert.equal(combined.members[0].range.endLine,4);
 const swapped=structuredClone(grouped.config.observations);
 swapped[0].dependencies[0].importedMembers.reverse();
 const changed=await reviewPythonImports({...grouped.config,observations:swapped});
 assert.equal(changed.status,'INCOMPLETE');
 assert.deepEqual(changed.members,[]);
 console.log('Reviewed grouped import positions and rejected reordered aliases');
}finally{await rm(root,{recursive:true,force:true});}
