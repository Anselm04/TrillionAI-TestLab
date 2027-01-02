import assert from 'node:assert/strict';
import {test} from 'node:test';
import {createHash,generateKeyPairSync,randomUUID} from 'node:crypto';
import {mkdtemp,rm} from 'node:fs/promises';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {makeObservation,sealReport} from '../src/evidence.js';
import {DurableExecution} from '../src/durable-execution.js';
import * as review from '../src/python-runtime-reviewed-profile.js';
const hash=v=>createHash('sha256').update(v).digest('hex');
const b64=v=>Buffer.from(v).toString('base64');
const source=Buffer.from('print(42)\n');
const fixture={revisionSha256:hash('fixture-revision'),path:'fixture.py',sourceSha256:hash(source),expectedExitCode:0,expectedStdoutBase64:b64('42\n'),expectedStderrBase64:''};
const manifest={schemaVersion:1,pythonVersion:'3.12.8',baseImage:'python@sha256:'+hash('image'),analyzerSha256:hash('analyzer'),grammarSha256:hash('grammar'),runtimeSha256:hash('runtime'),kernelSha256:hash('kernel'),initrdSha256:hash('initrd')};
const options={profileId:'python-runtime-reviewed',testId:'python-fixture',environmentId:'qemu-python-ast-v1',source,runtimeFixture:fixture,toolchainManifest:manifest};
const capacity=()=>true;
function endpoint(output,defect){
  let report;
  return {async execute({request}){
    const actual=JSON.parse(request);assert.equal(actual.sourceBase64,b64(source));
    const matches=output==='42\n';const exitCode=matches?0:1;const behaviorStatus=matches?'MATCHED_EXPECTED_BEHAVIOR':'BEHAVIOR_MISMATCH';
    const oracleSha256=hash(JSON.stringify(fixture));const summary={schemaVersion:1,guestExitCode:0,oracleSha256,behaviorStatus,proof:'NOT_A_PROOF'};
    const observation=makeObservation({checkId:'python-runtime-fixture',command:'python -I -S -B -',runnerResult:{exitCode,output:JSON.stringify(summary)},environment:{engine:'qemu-python-ast-v1',...manifest,network:'none',sourceReadOnly:true,childUid:1000,childGid:1000,memoryMiB:256,cpuSeconds:10,workerTimeoutMs:15000,cleanupVerified:true}});
    report=sealReport({schemaVersion:1,id:randomUUID(),project:'python-ast-analysis',profile:'python-runtime-fixture',sourceRevision:fixture.revisionSha256,sourcePath:fixture.path,sourceSha256:fixture.sourceSha256,sourceInventorySha256:hash('testlab-python-source-v2\n'+fixture.revisionSha256+'\n'+JSON.stringify({path:fixture.path,sha256:fixture.sourceSha256,bytes:source.length})+'\n'),status:observation.status,behaviorStatus,guestExitCode:0,oracleSha256,execution:{engine:'qemu-python-ast-v1',kernelSha256:manifest.kernelSha256,initrdSha256:manifest.initrdSha256,payloadSha256:hash('payload'),baseImage:manifest.baseImage,network:'disabled',sourceReadOnly:true,childUid:1000,childGid:1000,memoryMiB:256,cpuSeconds:10,workerTimeoutMs:15000,guestMilliseconds:100,vmCleanupVerified:true,tempCleanupVerified:true,cleanupVerified:defect!=='cleanup'},evidence:{error:null,stdoutBase64:b64(output),stderrBase64:''},observations:[observation],productionReady:false});
    if(defect==='tamper')report.evidence.stdoutBase64=b64('tampered');
    return {reportId:report.id,exitCode,behaviorStatus,guestExitCode:0,oracleSha256,cleanupVerified:true,stdoutBase64:b64(output),stderrBase64:''};
  },async readReport(id){assert.equal(id,report.id);return report;}};
}
async function setup(t,first,second,defect){
 const a=generateKeyPairSync('ed25519'),b=generateKeyPairSync('ed25519');
 const collector=review.createPythonRuntimeEvidenceRole({...options,role:'worker',privateKey:a.privateKey,...endpoint(first,defect)});
 const reviewer=review.createPythonRuntimeEvidenceRole({...options,role:'reviewer',privateKey:b.privateKey,...endpoint(second)});
 const profile=review.createReviewedPythonRuntimeProfile({...options,workerPublicKey:a.publicKey,reviewerPublicKey:b.publicKey,collect:collector,review:reviewer,checkCapacity:capacity});
 const root=await mkdtemp(join(tmpdir(),'testlab-python-runtime-review-'));t.after(()=>rm(root,{recursive:true,force:true}));
 const journal=new DurableExecution(join(root,'journal.sqlite'),{profiles:[profile]});
 try{const job=journal.submit({profileId:profile.id,revisionSha256:fixture.revisionSha256});await journal.runNext({checkCapacity:capacity,expectedRunId:job.runId});return {profile,job:journal.get(job.runId)};}finally{journal.close();}
}
test('independent signed Python runtime observations verify exact pass and failed oracle outcomes without exposing raw output',async t=>{
 for(const [output,status] of [['42\n','PASSED'],['41\n','FAILED']]){
  const {profile,job}=await setup(t,output,output);
  assert.equal(job.state,'VERIFIED',JSON.stringify(job));const o=job.result.observation;
  assert.equal(o.status,status);assert.equal(o.report.independentReplay,'MATCHED');
  assert.equal(o.report.productionReady,false);
  const context={runId:job.runId,profileId:profile.id,definitionSha256:profile.definitionSha256,revisionSha256:fixture.revisionSha256};
  assert.equal(await profile.verify(o,context),true);
  assert.equal(await profile.verify({...o,status:status==='PASSED'?'FAILED':'PASSED'},context),false);
  assert.equal(await profile.verify(o,{...context,runId:randomUUID()}),false);
  const altered=structuredClone(o); altered.report.worker.body.behavior.stdoutSha256=hash('substitution'); altered.evidenceId=hash(JSON.stringify(altered.report));
  assert.equal(await profile.verify(altered,context),false);
  const swapped=structuredClone(o); swapped.report.reviewer=swapped.report.worker; swapped.evidenceId=hash(JSON.stringify(swapped.report));
  assert.equal(await profile.verify(swapped,context),false);
  assert.doesNotMatch(JSON.stringify(o),/stdoutBase64|stderrBase64|print\(42\)/);
 }
});
test('different stdout despite matching failed verdict, changed report checksum and cleanup failure never verify',async t=>{
 for(const [a,b,defect] of [['41\n','40\n'],['42\n','42\n','tamper'],['42\n','42\n','cleanup']]){
  const {job}=await setup(t,a,b,defect);assert.equal(job.state,'BLOCKED',JSON.stringify(job));
 }
});
