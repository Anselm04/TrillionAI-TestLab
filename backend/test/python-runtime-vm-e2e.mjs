import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync} from 'node:crypto';
import {mkdtemp,readFile,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createPythonRuntimeFixtureExecutor} from '../src/vm-python-ast-runner.js';
import {signPythonToolchainApproval} from '../src/python-toolchain-trust.js';
import {readStoredReport} from '../src/core.js';
import {DurableExecution} from '../src/durable-execution.js';
import {createPythonRuntimeEvidenceRole,createReviewedPythonRuntimeProfile} from '../src/python-runtime-reviewed-profile.js';
const hash=v=>createHash('sha256').update(v).digest('hex');
const kernel=process.env.TESTLAB_PYTHON_KERNEL,initrd=process.env.TESTLAB_PYTHON_INITRD,manifestPath=process.env.TESTLAB_PYTHON_TOOLCHAIN_MANIFEST;
if(!kernel||!initrd||!manifestPath)throw Error('Python guest artifacts required');
const toolchainManifest=JSON.parse(await readFile(manifestPath,'utf8'));
const root=await mkdtemp(join(tmpdir(),'testlab-python-runtime-e2e-'));
const {privateKey,publicKey}=generateKeyPairSync('ed25519'),now=Date.now();
const toolchainApproval=signPythonToolchainApproval({manifest:toolchainManifest,privateKey,approvalId:'python-runtime-ci-fixtures',notBefore:now-1000,notAfter:now+600000});
try{
 for(const [script,expected] of [['print(6 * 7)\n','MATCHED_EXPECTED_BEHAVIOR'],['print(6 * 6)\n','BEHAVIOR_MISMATCH']]){
  const bytes=Buffer.from(script),sourceSha256=hash(bytes),revisionSha256=hash('ci-runtime:'+script),path='fixture.py';
  const runtimeFixture={revisionSha256,path,sourceSha256,expectedExitCode:0,expectedStdoutBase64:Buffer.from('42\n').toString('base64'),expectedStderrBase64:''};
  const a=generateKeyPairSync('ed25519'),b=generateKeyPairSync('ed25519');
  const testOptions={profileId:'python-runtime-reviewed',testId:'fixture',environmentId:'qemu-python-ast-v1',source:bytes,runtimeFixture,toolchainManifest};
  function role(name,privateKey){
   const workspaceRoot=join(root,sourceSha256+'-'+name+'-workspace'),reportRoot=join(root,sourceSha256+'-'+name+'-reports');
   const execute=createPythonRuntimeFixtureExecutor({kernel,initrd,toolchainManifest,toolchainApproval,toolchainTrust:{publicKey},runtimeFixture,workspaceRoot,reportRoot});
   return createPythonRuntimeEvidenceRole({...testOptions,role:name,privateKey,execute,readReport:id=>readStoredReport(reportRoot,id)});
  }
  const profile=createReviewedPythonRuntimeProfile({...testOptions,workerPublicKey:a.publicKey,reviewerPublicKey:b.publicKey,
   collect:role('worker',a.privateKey),review:role('reviewer',b.privateKey),checkCapacity:()=>true});
  const journal=new DurableExecution(join(root,sourceSha256+'.sqlite'),{profiles:[profile]});
  try{
   const job=journal.submit({profileId:profile.id,revisionSha256});
   await journal.runNext({expectedRunId:job.runId,checkCapacity:()=>true});
   const verified=journal.get(job.runId);assert.equal(verified.state,'VERIFIED',JSON.stringify(verified));
   const observation=verified.result.observation;assert.equal(observation.status,expected==='MATCHED_EXPECTED_BEHAVIOR'?'PASSED':'FAILED');
   assert.equal(observation.report.behavior.behaviorStatus,expected);assert.equal(observation.report.behavior.guestExitCode,0);
   assert.equal(observation.report.independentReplay,'MATCHED');assert.equal(observation.report.productionReady,false);
   assert.notEqual(observation.report.worker.body.reportId,observation.report.reviewer.body.reportId);
   assert.equal(await journal.verifyStoredObservation({runId:job.runId,observation}),true);
  }finally{journal.close();}
 }
}finally{await rm(root,{recursive:true,force:true});}
