import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync} from 'node:crypto';
import {mkdtemp,readFile,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createPythonProjectFixtureExecutor,registerPythonProjectFixture} from '../src/vm-python-ast-runner.js';
import {signPythonToolchainApproval} from '../src/python-toolchain-trust.js';
import {readStoredReport} from '../src/core.js';
import {DurableExecution} from '../src/durable-execution.js';
import {createPythonRuntimeEvidenceRole,createReviewedPythonRuntimeProfile} from '../src/python-runtime-reviewed-profile.js';
const hash=v=>createHash('sha256').update(v).digest('hex');
const file=(path,text)=>({path,sourceSha256:hash(text),sourceBase64:Buffer.from(text).toString('base64')});
const kernel=process.env.TESTLAB_PYTHON_KERNEL,initrd=process.env.TESTLAB_PYTHON_INITRD,manifestPath=process.env.TESTLAB_PYTHON_TOOLCHAIN_MANIFEST;
if(!kernel||!initrd||!manifestPath)throw Error('Python guest artifacts required');
const toolchainManifest=JSON.parse(await readFile(manifestPath,'utf8'));
const root=await mkdtemp(join(tmpdir(),'testlab-python-project-e2e-'));
const {privateKey,publicKey}=generateKeyPairSync('ed25519'),now=Date.now();
const toolchainApproval=signPythonToolchainApproval({manifest:toolchainManifest,privateKey,approvalId:'python-project-ci-fixtures',notBefore:now-1000,notAfter:now+600000});
try{
 for(const faulty of [false,true]){
  const revisionSha256=hash('ci-project:'+faulty);
  const projectRequest=Buffer.from(JSON.stringify({schemaVersion:1,revisionSha256,testModule:'tests.test_maths',files:[
   file('maths.py',`def double(value): return value * ${faulty?3:2}\n`),file('tests/__init__.py',''),
   file('tests/test_maths.py','from unittest import TestCase\nfrom maths import double\nclass Tests(TestCase):\n def test_positive(self): self.assertEqual(double(2), 4)\n def test_zero(self): self.assertEqual(double(0), 0)\n')
  ]}));
  const runtimeProject=registerPythonProjectFixture(projectRequest,{expectedTests:2});
  const a=generateKeyPairSync('ed25519'),b=generateKeyPairSync('ed25519');
  const testOptions={profileId:'python-reviewed-project',testId:'project-suite',environmentId:'qemu-python-ast-v1',projectRequest,runtimeProject,toolchainManifest};
  function role(name,privateKey){
   const workspaceRoot=join(root,revisionSha256+'-'+name+'-workspace'),reportRoot=join(root,revisionSha256+'-'+name+'-reports');
   const execute=createPythonProjectFixtureExecutor({kernel,initrd,toolchainManifest,toolchainApproval,toolchainTrust:{publicKey},runtimeProject,workspaceRoot,reportRoot});
   return createPythonRuntimeEvidenceRole({...testOptions,role:name,privateKey,execute,readReport:id=>readStoredReport(reportRoot,id)});
  }
  const profile=createReviewedPythonRuntimeProfile({...testOptions,workerPublicKey:a.publicKey,reviewerPublicKey:b.publicKey,collect:role('worker',a.privateKey),review:role('reviewer',b.privateKey),checkCapacity:()=>true});
  const journal=new DurableExecution(join(root,revisionSha256+'.sqlite'),{profiles:[profile]});
  try{
   const job=journal.submit({profileId:profile.id,revisionSha256});
   await journal.runNext({expectedRunId:job.runId,checkCapacity:()=>true});
   const verified=journal.get(job.runId);assert.equal(verified.state,'VERIFIED',JSON.stringify(verified));
   const result=verified.result.observation;
   assert.equal(result.status,faulty?'FAILED':'PASSED');assert.equal(result.report.behavior.testSummary.testsRun,2);assert.equal(result.report.behavior.testSummary.failures,faulty?1:0);
   assert.equal(result.report.independentReplay,'MATCHED');assert.equal(result.report.productionReady,false);
   assert.notEqual(result.report.worker.body.reportId,result.report.reviewer.body.reportId);
   assert.equal(await journal.verifyStoredObservation({runId:job.runId,observation:result}),true);
  }finally{journal.close();}
 }
}finally{await rm(root,{recursive:true,force:true});}
