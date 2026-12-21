import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync} from 'node:crypto';
import {mkdtemp,readFile,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createPythonRuntimeFixtureExecutor} from '../src/vm-python-ast-runner.js';
import {signPythonToolchainApproval} from '../src/python-toolchain-trust.js';
import {readStoredReport} from '../src/core.js';
const hash=v=>createHash('sha256').update(v).digest('hex');
const kernel=process.env.TESTLAB_PYTHON_KERNEL,initrd=process.env.TESTLAB_PYTHON_INITRD,manifestPath=process.env.TESTLAB_PYTHON_TOOLCHAIN_MANIFEST;
if(!kernel||!initrd||!manifestPath)throw Error('Python guest artifacts required');
const toolchainManifest=JSON.parse(await readFile(manifestPath,'utf8'));
const root=await mkdtemp(join(tmpdir(),'testlab-python-runtime-e2e-'));
const workspaceRoot=join(root,'workspace'),reportRoot=join(root,'reports');
const {privateKey,publicKey}=generateKeyPairSync('ed25519'),now=Date.now();
const toolchainApproval=signPythonToolchainApproval({manifest:toolchainManifest,privateKey,approvalId:'python-runtime-ci-fixtures',notBefore:now-1000,notAfter:now+600000});
try{
 for(const [script,expected] of [['print(6 * 7)\n','MATCHED_EXPECTED_BEHAVIOR'],['print(6 * 6)\n','BEHAVIOR_MISMATCH']]){
  const bytes=Buffer.from(script),sourceSha256=hash(bytes),revisionSha256=hash('ci-runtime:'+script),path='fixture.py';
  const runtimeFixture={revisionSha256,path,sourceSha256,expectedExitCode:0,expectedStdoutBase64:Buffer.from('42\n').toString('base64'),expectedStderrBase64:''};
  const execute=createPythonRuntimeFixtureExecutor({kernel,initrd,toolchainManifest,toolchainApproval,toolchainTrust:{publicKey},runtimeFixture,workspaceRoot,reportRoot});
  const result=await execute({request:Buffer.from(JSON.stringify({schemaVersion:1,path,revisionSha256,sourceSha256,sourceBase64:bytes.toString('base64')}))});
  assert.equal(result.behaviorStatus,expected,JSON.stringify(result));assert.equal(result.guestExitCode,0);
  assert.equal(result.cleanupVerified,true);assert.equal(result.exitCode,expected==='MATCHED_EXPECTED_BEHAVIOR'?0:1);
  const report=await readStoredReport(reportRoot,result.reportId);
  assert.equal(report.behaviorStatus,expected);assert.equal(report.productionReady,false);
 }
}finally{await rm(root,{recursive:true,force:true});}
