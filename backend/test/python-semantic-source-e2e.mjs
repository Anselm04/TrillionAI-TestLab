// This is a controlled host fixture. The VM integration exercises isolated
// parsing and a second guest invocation. Neither path executes the source.
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {mkdtemp,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {createPythonSemanticReplay} from '../src/python-semantic-replay.js';
import {describeGrammarSourceChunks} from '../src/hcie-grammar-chunks.js';
import {HcieSourceStore} from '../src/hcie-source-store.js';
import {createSemanticEvidenceBundle} from '../src/semantic-evidence.js';
import {reviewSemanticSources} from '../src/semantic-source-review.js';

const hash=data=>createHash('sha256').update(data).digest('hex');
const executable=process.argv[2];
assert.ok(executable&&process.argv.length===3);
const worker=fileURLToPath(new URL('../tools/python-ast-worker.py',import.meta.url));
const root=await mkdtemp(join(tmpdir(),'testlab-python-evidence-'));
try{
 const path='src/π example.py';
 const revisionSha256=hash('local-parser-fixture');
 const sources=[
  'import math\nfrom helpers import choose as hint\nVALUE = 3\ndef add(a: int, b: int) -> int:\n    return a + b\n',
  'from helpers import choose as hint\nfrom helpers import alternate as fallback\nvalue = hint(fallback)\n',
  'π = 4\r\nclass Δ:\r\n    async def value(self, x: int):\r\n        return π + x\r\n',
 ];
 for(const [ordinal,source] of sources.entries()){
  const bytes=Buffer.from(source);
  const request={schemaVersion:1,path,sourceSha256:hash(bytes),revisionSha256,sourceBase64:bytes.toString('base64')};
  function parseFixture(){
   const child=spawnSync(executable,['-I','-B',worker],{input:JSON.stringify(request),
    timeout:15000,maxBuffer:384*1024,encoding:'utf8'});
   assert.ifError(child.error);
   assert.equal(child.status,0,child.stderr);
   return JSON.parse(child.stdout);
  }
  const result=parseFixture();
  assert.equal(result.parseStatus,'PARSED');
  assert.equal(result.languageVersion,'3.12.8');
  assert.equal(result.sourceSha256,request.sourceSha256);
  assert.equal(result.revisionSha256,revisionSha256);
  const store=new HcieSourceStore(join(root,'store'));
  const file=join(root,ordinal+'.py');
  await writeFile(file,bytes,{mode:0o400});
  const captured=await store.capture(file);
  const inventoryEntries=[{path,sha256:captured.sha256,bytes:captured.bytes,status:'INDEXED',reason:null}];
  const inventoryDigest=hash(revisionSha256+'\n'+JSON.stringify(inventoryEntries[0])+'\n');
  const expected={tenantId:'fixture-tenant',runId:'host-'+ordinal,revisionSha256,
   policySha256:hash('reviewed-physical-ranges-v1'),inventoryDigest};
  const {symbols,references,dependencies,completedCapabilities}=result;
  const sourceFiles=[{path,bytes:bytes.length,sourceSha256:result.sourceSha256,language:result.language,
   languageVersion:result.languageVersion,frameworks:[],parseStatus:result.parseStatus,toolchain:result.analyzer}];
  const input={schemaVersion:3,...expected,inventoryEntries,sourceFiles,symbols,references,dependencies,completedCapabilities};
  const check=bundle=>reviewSemanticSources({bundle,store,expected:{...expected,bundleSha256:bundle.bundleSha256}});
  const bundle=createSemanticEvidenceBundle(input);
  const report=await check(bundle);
  // Keep the host run identities separate from VM evidence. This also
  // exercises the exact normalization the HCIE verifier receives.
  function observation(data,executionReportId){
   const {analyzerSha256,runtimeSha256,grammarSha256}=data.analyzer;
   const {topLevelNodes,language,languageVersion,sourcePath,sourceSha256,
    parseStatus,coverage,diagnostics,symbols,references,dependencies,completedCapabilities}=data;
   const parserEvidence={schemaVersion:1,revisionSha256,sourcePath,sourceSha256,language,
    languageVersion,analyzerSha256,runtimeSha256,grammarSha256,topLevelNodes};
   const sourceFile={...sourceFiles[0],toolchain:data.analyzer};
   return {executionReportId,parserEvidence,sourceFile,parseStatus,coverage,diagnostics,
    symbols,references,dependencies,completedCapabilities};
  }
  const original=observation(result,'host-first-'+ordinal);
  const replay=async({sourceBytes})=>{
   assert.deepEqual(sourceBytes,bytes);
   return observation(parseFixture(),'host-second-'+ordinal);
  };
  const config={expected:{...expected,bundleSha256:bundle.bundleSha256},original,bundle,store,
   sourceBytes:bytes,reviewerId:'local-structural-check',checkCapacity:()=>true,replay};
  const partition={store,entry:inventoryEntries[0],revisionSha256,parserEvidence:original.parserEvidence,
   checkCapacity:()=>true,onChunk:async()=>{}};
  const chunks=await describeGrammarSourceChunks({...partition,verifyParserEvidence:createPythonSemanticReplay(config)});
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
   const mismatch=createPythonSemanticReplay({...config,replay:async scope=>({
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
}finally{await rm(root,{recursive:true,force:true});}
