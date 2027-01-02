import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync} from 'node:crypto';
import {mkdtemp,readFile,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createPythonProjectFixtureExecutor,registerPythonProjectFixture} from '../src/vm-python-ast-runner.js';
import {signPythonToolchainApproval} from '../src/python-toolchain-trust.js';
import {readStoredReport} from '../src/core.js';
import {DurableExecution} from '../src/durable-execution.js';
import {createReviewedCapabilityRegistry} from '../src/capability-registry.js';
import {runWholeSystemAssurance} from '../src/whole-system-assurance.js';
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
  const scope={tenantId:'ci-python-tenant',projectId:'approved-python-'+String(faulty)};
  const testOptions={profileId:'python-reviewed-project',testId:'project-suite',environmentId:'qemu-python-ast-v1',projectRequest,runtimeProject,toolchainManifest,scope};
  function role(name,privateKey){
   const workspaceRoot=join(root,revisionSha256+'-'+name+'-workspace'),reportRoot=join(root,revisionSha256+'-'+name+'-reports');
   const execute=createPythonProjectFixtureExecutor({kernel,initrd,toolchainManifest,toolchainApproval,toolchainTrust:{publicKey},runtimeProject,workspaceRoot,reportRoot});
   const observe=createPythonRuntimeEvidenceRole({...testOptions,role:name,privateKey,execute:async input=>{
    const result=await execute(input);
    // Synthetic qualification fixture diagnostics only; never log customer source.
    if(result.exitCode===null||result.error){const report=await readStoredReport(reportRoot,result.reportId);console.error(JSON.stringify({role:name,error:result.error,guestTail:report.evidence.serialStdout?.slice(-3000),stderr:report.evidence.serialStderr?.slice(-1000)}));}
    return result;
   },readReport:id=>readStoredReport(reportRoot,id)});
   return async(context,signal)=>{try{return await observe(context,signal);}catch(error){console.error('Project fixture role '+name+': '+error.message);throw error;}};
  }
  const profile=createReviewedPythonRuntimeProfile({...testOptions,workerPublicKey:a.publicKey,reviewerPublicKey:b.publicKey,collect:role('worker',a.privateKey),review:role('reviewer',b.privateKey),checkCapacity:()=>true});
  const registry=createReviewedCapabilityRegistry({scope,revisionSha256,registrations:[{scope,revisionSha256,profile,testId:'project-suite',environmentId:'qemu-python-ast-v1',componentId:'python',domain:'functional',requirementIds:['project-tests']}]});
  const principal={local:false,tenantId:scope.tenantId,userId:'ci-fixture-user',projects:[scope.projectId],permissions:['runs:read','runs:submit']};
  const input={catalogSemanticAnalysis:'NOT_IMPLEMENTED',components:[{id:'python',revisionSha256,semanticAnalysis:'NOT_IMPLEMENTED',proof:'NOT_A_PROOF',wholeSystem:'NOT_ASSURED',runStatus:'NOT_EXECUTED'}],propertyManifest:{revisionSha256,properties:[{id:'project-tests',componentIds:['python'],assumptions:['Approved bounded standard-library project']}]}};
  const journal=new DurableExecution(join(root,revisionSha256+'.sqlite'),{profiles:registry.profiles,scope});
  try{
   const result=await runWholeSystemAssurance(input,{registry,journal,requirements:[{id:'project-tests',title:'Approved project tests'}],principal,cycleId:'python-project',checkCapacity:()=>true});
   const test=result.propertyTrace.properties[0].reviewedRuntime.tests[0];
   assert.equal(test.status,faulty?'FAILED':'PASSED',JSON.stringify(result));
   const job=journal.get(test.evidence.runId);assert.equal(job.state,'VERIFIED');
   const observation=job.result.observation;assert.equal(observation.report.behavior.testSummary.testsRun,2);assert.equal(observation.report.behavior.testSummary.failures,faulty?1:0);
   assert.equal(observation.report.independentReplay,'MATCHED');assert.equal(observation.report.productionReady,false);
   assert.notEqual(observation.report.worker.body.reportId,observation.report.reviewer.body.reportId);
   assert.deepEqual(observation.report.worker.body.projectScope,scope);assert.deepEqual(observation.report.reviewer.body.projectScope,scope);
   assert.equal(observation.report.meter.workerGuestMilliseconds,observation.report.worker.body.guestMilliseconds);
   assert.equal(observation.report.meter.reviewerGuestMilliseconds,observation.report.reviewer.body.guestMilliseconds);
   assert.ok(observation.report.meter.workerGuestMilliseconds>0);assert.ok(observation.report.meter.reviewerGuestMilliseconds>0);
   assert.equal(observation.report.meter.billingAuthorized,false);
   assert.equal(await journal.verifyStoredObservation({runId:job.runId,observation}),true);
  }finally{journal.close();}
 }
}finally{await rm(root,{recursive:true,force:true});}
