import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {parsePythonRuntimeGuestResult} from '../src/vm-python-ast-runner.js';
const hash=v=>createHash('sha256').update(v).digest('hex');
const context={challenge:'a'.repeat(64),revisionSha256:'b'.repeat(64),sourcePath:'fixture.py',sourceSha256:'c'.repeat(64),sourceBytes:9,
 toolchainManifest:{runtimeSha256:'d'.repeat(64)}};
context.runtimeFixture={revisionSha256:context.revisionSha256,path:context.sourcePath,sourceSha256:context.sourceSha256,
 expectedExitCode:0,expectedStdoutBase64:Buffer.from('42\n').toString('base64'),expectedStderrBase64:''};
function result(overrides={}){
 const {challenge,revisionSha256,sourcePath,sourceSha256,sourceBytes,toolchainManifest}=context;
 const inventoryDigest=hash('testlab-python-source-v2\n'+revisionSha256+'\n'+JSON.stringify({path:sourcePath,sha256:sourceSha256,bytes:sourceBytes})+'\n');
 const report={schemaVersion:2,challenge,revisionSha256,sourcePath,sourceSha256,inventoryDigest,
 runtimeSha256:toolchainManifest.runtimeSha256,inputVerified:true,toolchainVerified:true,cleanupVerified:true,childUid:1000,childGid:1000,
 timedOut:false,truncated:false,workerExitCode:0,stdoutBase64:context.runtimeFixture.expectedStdoutBase64,stderrBase64:'',...overrides};
 return {exitCode:0,cleanupVerified:true,stdout:'TESTLAB_PYTHON_RUNTIME_RESULT:'+Buffer.from(JSON.stringify(report)).toString('base64')};
}
test('matching runtime output and exit earns only a bounded behavior match',()=>{
 const observed=parsePythonRuntimeGuestResult(result(),context);
 assert.equal(observed.exitCode,0);assert.equal(observed.behaviorStatus,'MATCHED_EXPECTED_BEHAVIOR');assert.equal(observed.proof,'NOT_A_PROOF');
});
test('zero exit, wrong output fails independent expected behavior',()=>{
 const observed=parsePythonRuntimeGuestResult(result({stdoutBase64:Buffer.from('41\n').toString('base64')}),context);
 assert.equal(observed.exitCode,1);assert.equal(observed.guestExitCode,0);assert.equal(observed.behaviorStatus,'BEHAVIOR_MISMATCH');
});
test('nonzero exit and unexpected stderr fail even when stdout matches',()=>{
 for(const override of [{workerExitCode:1},{stderrBase64:'eA=='}])assert.equal(parsePythonRuntimeGuestResult(result(override),context).exitCode,1);
});
test('scope, cleanup, malformed bytes, duplicate serial records, and limits cannot pass',()=>{
 for(const override of [{challenge:'f'.repeat(64)},{cleanupVerified:false},{truncated:true},{timedOut:true},{stdoutBase64:'?'},
 {childUid:0},{sourceSha256:'f'.repeat(64)},{workerExitCode:-9}]){
  const observed=parsePythonRuntimeGuestResult(result(override),context);assert.equal(observed.exitCode,null);assert.ok(observed.error);
 }
 const duplicate=result();duplicate.stdout+='\n'+duplicate.stdout;assert.equal(parsePythonRuntimeGuestResult(duplicate,context).exitCode,null);
 const scope={...context,runtimeFixture:{...context.runtimeFixture,path:'other.py'}};assert.equal(parsePythonRuntimeGuestResult(result(),scope).exitCode,null);
});
