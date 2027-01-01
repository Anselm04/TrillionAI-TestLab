import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync} from 'node:crypto';
import {mkdtemp,mkdir,readFile,readdir,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {readStoredReport} from '../src/core.js';
import {matchSubmittedPythonMemberDeclarations,resolveSubmittedPythonImports,traceSubmittedPythonDependencies} from '../src/python-submitted-imports.js';
import {createPythonAstAdapter} from '../src/python-ast-adapter.js';
import {signPythonToolchainApproval} from '../src/python-toolchain-trust.js';
import {createPythonVmExecutor} from '../src/vm-python-ast-runner.js';
import {HcieSourceStore} from '../src/hcie-source-store.js';
import {HcieChunkStore} from '../src/hcie-chunk-store.js';
import {createPythonSemanticReplay} from '../src/python-semantic-replay.js';
import {reviewPythonImports} from '../src/python-import-review.js';
import {createSemanticEvidenceBundle} from '../src/semantic-evidence.js';

const hash=value=>createHash('sha256').update(value).digest('hex');
const kernel=process.env.TESTLAB_PYTHON_KERNEL;
const initrd=process.env.TESTLAB_PYTHON_INITRD;
const manifestPath=process.env.TESTLAB_PYTHON_TOOLCHAIN_MANIFEST;
if(!kernel||!initrd||!manifestPath)throw Error('Python AST guest artifacts are required');
const toolchainManifest=JSON.parse(await readFile(manifestPath,'utf8'));
const root=await mkdtemp(join(tmpdir(),'testlab-python-ast-e2e-'));
const workspaceRoot=join(root,'workspace');
const reportRoot=join(root,'reports');
const storeRoot=join(root,'source-store');
await Promise.all([mkdir(workspaceRoot,{mode:0o700}),mkdir(reportRoot,{mode:0o700}),mkdir(storeRoot,{mode:0o700})]);
const sourceBytes=Buffer.from('import math\nfrom helpers import choose as hint\nVALUE = 3\ndef add(a: int, b: int) -> int:\n    return a + b\n');
const logicalPath='src/π example.py';
const helperBytes=Buffer.from('import collections\nanswer = 42\ndef choose():\n    return answer\n');
const helperPath='src/helpers.py';
const revisionSha256=hash('immutable-python-project-revision');
const {privateKey,publicKey}=generateKeyPairSync('ed25519');
const now=Date.now();
const toolchainApproval=signPythonToolchainApproval({
 manifest:toolchainManifest,privateKey,approvalId:'python-vm-ci-fixture',
 // Allow five sequential guests, including read-only ISO preparation.
 notBefore:now-1000,notAfter:now+15*60*1000
});
const execute=createPythonVmExecutor({
 toolchainApproval,toolchainTrust:{publicKey},
 kernel,initrd,toolchainManifest,workspaceRoot,reportRoot,
 project:'testlab-python-ast-e2e',acceleration:'tcg',timeoutMs:120000
});
const parse=createPythonAstAdapter({
 execute,workerPath:'/testlab/backend/tools/python-ast-worker.py',
 approvedToolchain:toolchainManifest
});

function evidenceFor(runId,observations,entries){
 const inventoryEntries=[...entries].sort((a,b)=>Buffer.compare(Buffer.from(a.path),Buffer.from(b.path)));
 const inventoryDigest=hash(revisionSha256+'\n'+inventoryEntries.map(entry=>JSON.stringify(entry)+'\n').join(''));
 const scope={tenantId:'tenant-python-e2e',runId,revisionSha256,inventoryDigest,policySha256:hash('python-e2e-policy')};
 const {completedCapabilities}=observations[0];
 for(const observation of observations)assert.deepEqual(observation.completedCapabilities,completedCapabilities);
 const bundle=createSemanticEvidenceBundle({schemaVersion:3,...scope,inventoryEntries,completedCapabilities,
  sourceFiles:observations.map(file=>file.sourceFile),symbols:observations.flatMap(file=>file.symbols),
  references:observations.flatMap(file=>file.references),dependencies:observations.flatMap(file=>file.dependencies)
 });
 return {bundle,expected:{...scope,bundleSha256:bundle.bundleSha256}};
}

async function checkGuestReport(id,observation){
 const report=await readStoredReport(reportRoot,id);
 assert.ok(report,`sealed VM execution report ${id} was not persisted`);
 assert.equal(report.sourcePath,observation.sourceFile.path);
 assert.equal(report.sourceSha256,observation.sourceSha256);
 assert.equal(report.sourceRevision,revisionSha256);
 assert.equal(report.parseStatus,'PARSED');
 assert.equal(report.execution.cleanupVerified,true);
}
try{
 const result=await parse({path:logicalPath,sourceBytes,revisionSha256});
 assert.equal(result.parseStatus,'PARSED');
 assert.equal(result.sourceFile.language,'python');
 assert.equal(result.sourceFile.languageVersion,'3.12.8');
 assert.ok(result.parserEvidence);
 assert.equal(result.runtime.uid,1000);
 assert.equal(result.runtime.gid,1000);
 assert.equal(result.executionReportId?.length>0,true);
 assert.ok(result.symbols.some(symbol=>symbol.name==='add'));
 assert.ok(result.symbols.some(symbol=>symbol.name==='VALUE'));
 assert.ok(result.references.length>0);
 assert.ok(result.references.every(reference=>reference.resolution==='UNRESOLVED'));
 assert.ok(result.dependencies.some(edge=>edge.requested==='math'&&edge.status==='UNRESOLVED'));

 const helper = await parse({path:helperPath,sourceBytes:helperBytes,revisionSha256});
 assert.equal(helper.parseStatus,'PARSED');
 assert.ok(helper.executionReportId?.length>0,'submitted helper was not parsed in the VM');
 const submitted = resolveSubmittedPythonImports({files:[result,helper],revisionSha256,sourceRoot:'src'});
 assert.equal(submitted.files[0].imports.find(edge=>edge.requested==='helpers')?.toPath,'src/helpers.py');
 assert.equal(submitted.files[0].imports.find(edge=>edge.requested==='math')?.status,'UNRESOLVED');

 const candidate=matchSubmittedPythonMemberDeclarations({files:[result,helper],revisionSha256,sourceRoot:'src'});
 assert.deepEqual(candidate.members.map(member=>[member.name,member.localName,member.status,member.symbolId]),[
  ['choose','hint','DECLARATION_CANDIDATE',helper.symbols.find(symbol=>symbol.name==='choose').symbolId]
 ]);
 assert.equal(candidate.runtimeResolution,'NOT_EVALUATED');

 const trace=traceSubmittedPythonDependencies({files:[result,helper],revisionSha256,sourceRoot:'src',entryPath:logicalPath});
 assert.equal(trace.status,'UNRESOLVED_IMPORTS_REMAIN');
 assert.deepEqual(trace.files.map(file=>file.path),['src/helpers.py',logicalPath]);
 assert.deepEqual(trace.unresolvedImports.map(edge=>[edge.fromPath,edge.requested]),[
  ['src/helpers.py','collections'],[logicalPath,'math']
 ]);

 const sourceStore=new HcieSourceStore(storeRoot);
 await mkdir(join(root,'src'),{mode:0o700});
 async function capture(path,bytes){
  const sourcePath=join(root,path);
  await writeFile(sourcePath,bytes,{mode:0o400});
  const captured=await sourceStore.capture(sourcePath);
  return {path,sha256:captured.sha256,bytes:captured.bytes,status:'INDEXED',reason:null};
 }
 const entry=await capture(logicalPath,sourceBytes);
 const {bundle,expected}=evidenceFor('run-python-e2e',[result],[entry]);
 assert.equal(bundle.sourceFiles[0].toolchain.runtimeSha256,toolchainManifest.runtimeSha256);
 assert.equal(bundle.coverage.unresolvedReferences,result.references.length);
 assert.deepEqual(new Set(bundle.dependencies.map(edge=>edge.requested)),new Set(['math','helpers']));

 const chunks=new HcieChunkStore(join(root,'chunks.sqlite'),{revisionSha256});
 const verifyReplay=createPythonSemanticReplay({
  bundle,expected,store:sourceStore,sourceBytes,original:result,
  replay:parse,reviewerId:'python-ast-ci-replay',checkCapacity:async()=>true
 });
 let grammarChunks=0,replayReportId;
 try{
  const chunkReport=await chunks.index({
   store:sourceStore,entry,maxChunkBytes:1024,parserEvidence:result.parserEvidence,
   checkCapacity:async()=>true,
   async verifyParserEvidence(evidence){
    const review=await verifyReplay(evidence);
    assert.equal(review.accepted,true,'Python guest replay or preserved source differed');
    replayReportId=review.replayReportId;
    assert.notEqual(replayReportId,result.executionReportId);
    assert.equal(review.sourceReview.semanticCompletenessVerified,false);
    assert.equal(review.sourceReview.verifiedPythonImports,2);
    return review;
   }
  });
  assert.ok(chunkReport.grammarBoundaryChunks>=1);
  grammarChunks=chunkReport.grammarBoundaryChunks;
  const page=chunks.page({path:entry.path,after:-1,limit:20});
  assert.ok(page.entries.some(chunk=>chunk.partitionMode==='AST_BOUNDARY'));
  assert.ok(page.entries.every(chunk=>chunk.runtimeSha256===toolchainManifest.runtimeSha256));
 }finally{chunks.close();}

 const observations=[result,helper];
 const helperEntry=await capture(helperPath,helperBytes);
 const combined=evidenceFor('run-python-imports-e2e',observations,[entry,helperEntry]);
 const review=await reviewPythonImports({
  ...combined,store:sourceStore,observations,sourceRoot:'src',
  replay:parse,reviewerId:'python-ast-ci-import-replay',checkCapacity:async()=>true
 });
 assert.equal(review.status,'DECLARATION_CANDIDATES_REVIEWED');
 assert.equal(review.sourceReview.status,'SOURCE_RANGES_VERIFIED');
 assert.equal(review.sourceReview.bundleSha256,combined.expected.bundleSha256);
 assert.equal(review.sourceReview.verifiedFiles,2);
 assert.equal(review.sourceReview.verifiedBytes,sourceBytes.length+helperBytes.length);
 assert.equal(review.sourceReview.verifiedPythonImports,3);
 assert.equal(review.sourceReview.semanticCompletenessVerified,false);
 assert.equal(review.sourceReview.resolutionVerified,false);
 assert.equal(review.members.length,1);
 const [member]=review.members;
 assert.equal(member.fromPath,logicalPath);
 assert.equal(member.toPath,helperPath);
 assert.equal(member.dependencyId,result.dependencies.find(edge=>edge.requested==='helpers').dependencyId);
 assert.equal(member.name,'choose');
 assert.equal(member.localName,'hint');
 assert.equal(member.status,'DECLARATION_CANDIDATE');
 assert.equal(member.symbolId,helper.symbols.find(symbol=>symbol.name==='choose').symbolId);

 assert.equal(review.replays.length,2);
 const ids=[result.executionReportId,helper.executionReportId,replayReportId,...review.replays.map(row=>row.replayReportId)];
 assert.equal(new Set(ids).size,5,'each original parse and each replay must have a distinct VM report');
 await checkGuestReport(replayReportId,result);
 for(const observation of observations){
  const row=review.replays.find(replay=>replay.path===observation.sourceFile.path);
  assert.equal(row?.originalReportId,observation.executionReportId);
  await checkGuestReport(row.originalReportId,observation);
  await checkGuestReport(row.replayReportId,observation);
 }
 const reports=await readdir(reportRoot);
 assert.ok(reports.length>=5,'sealed VM execution reports were not persisted');
 console.log(JSON.stringify({
  status:'PASS',parseStatus:result.parseStatus,language:'python',pythonVersion:result.sourceFile.languageVersion,
  symbols:result.symbols.length,references:result.references.length,imports:result.dependencies.length,
  grammarChunks,vmReport:result.executionReportId,replayReportId,sourceReview:'SOURCE_RANGES_VERIFIED',
  importReview:review.status,importReplays:review.replays,importCandidates:review.members.length,
  toolchainSha256:toolchainManifest.runtimeSha256,reportFiles:reports.length
 }));
}catch(error){
 const reports=await readdir(reportRoot).catch(()=>[]);
 for(const name of reports){
  const content=await readFile(join(reportRoot,name),'utf8').catch(()=>'<unreadable report>');
  console.error('PYTHON_VM_REPORT '+name+' '+content);
 }
 throw error;
}finally{
 await rm(root,{recursive:true,force:true});
}
