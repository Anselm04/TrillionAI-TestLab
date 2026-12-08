import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {test} from 'node:test';
import {parsePythonGuestResult,pythonGuestArguments,createPythonVmExecutor} from '../src/vm-python-ast-runner.js';

const hash=value=>createHash('sha256').update(value).digest('hex');
const revisionSha256='a'.repeat(64),challenge='b'.repeat(64),path='src/example.py';
const source=Buffer.from('x = 1\n'),sourceSha256=hash(source);
const toolchainManifest={
 schemaVersion:1,pythonVersion:'3.12.8',analyzerSha256:'c'.repeat(64),
 grammarSha256:'d'.repeat(64),runtimeSha256:'e'.repeat(64),
 baseImage:'python@sha256:'+'f'.repeat(64),kernelSha256:'1'.repeat(64),initrdSha256:'2'.repeat(64)
};
function guestResult(overrides={}){
 const worker={
  schemaVersion:1,status:'PARSED',parseStatus:'PARSED',sourcePath:path,sourceSha256,
  sourceBytes:source.length,revisionSha256,language:'python',languageVersion:'3.12.8',
  analyzer:{analyzerId:'testlab-python-ast',analyzerVersion:'0.1.0',analyzerSha256:toolchainManifest.analyzerSha256,
   grammarId:'cpython-peg-python',grammarVersion:'3.12.8',grammarSha256:toolchainManifest.grammarSha256,
   runtimeSha256:toolchainManifest.runtimeSha256},
  runtime:{implementation:'CPython',version:'3.12.8',uid:1000,gid:1000,runtimeSha256:toolchainManifest.runtimeSha256},
  topLevelNodes:[{nodeId:hash('node'),kind:'Assign',startByte:0,endByte:5,startLine:1,endLine:1}],
  symbols:[],references:[],dependencies:[],completedCapabilities:['AST'],diagnostics:[],
  coverage:{truncated:false}
 };
 const report={
  schemaVersion:1,challenge,revisionSha256,inputVerified:true,sourcePath:path,sourceSha256,
  toolchainVerified:true,runtimeSha256:toolchainManifest.runtimeSha256,
  workerExitCode:0,timedOut:false,truncated:false,cleanupVerified:true,childUid:1000,childGid:1000,
  stdoutBase64:Buffer.from(JSON.stringify(worker)).toString('base64'),stderrBase64:''
 };
 Object.assign(report,overrides);
 return {exitCode:0,cleanupVerified:true,stdout:'TESTLAB_PYTHON_AST_RESULT:'+Buffer.from(JSON.stringify(report)).toString('base64')+'\n',stderr:''};
}

test('constructs a no-network read-only QEMU Python guest command',()=>{
 const args=pythonGuestArguments({kernel:'/tmp/kernel',initrd:'/tmp/initrd',payload:'/tmp/input.iso',challenge,revisionSha256});
 assert.ok(args.includes('-nic')&&args[args.indexOf('-nic')+1]==='none');
 assert.ok(args.includes('-kernel')&&args.includes('-initrd'));
 assert.ok(args.includes('-sandbox'));
 assert.ok(args.includes('file=/tmp/input.iso,format=raw,if=virtio,readonly=on'));
 assert.throws(()=>pythonGuestArguments({kernel:'/tmp/kernel,inject',initrd:'/tmp/initrd',payload:'/tmp/input.iso',challenge,revisionSha256}),/policy/);
});

test('accepts only a complete guest result with pinned parser and unprivileged runtime evidence',()=>{
 const result=parsePythonGuestResult(guestResult(),{challenge,revisionSha256,sourcePath:path,sourceSha256,sourceBytes:source.length,toolchainManifest});
 assert.equal(result.exitCode,0);
 assert.equal(result.cleanupVerified,true);
 assert.equal(result.parseStatus,'PARSED');
 const parsed=JSON.parse(result.stdout);
 assert.equal(parsed.runtime.uid,1000);
});

test('rejects missing cleanup, wrong identity, wrong runtime and malformed guest evidence',()=>{
 const options={challenge,revisionSha256,sourcePath:path,sourceSha256,sourceBytes:source.length,toolchainManifest};
 assert.notEqual(parsePythonGuestResult({...guestResult(),cleanupVerified:false},options).exitCode,0);
 const wrongUid=guestResult();
 const report=JSON.parse(Buffer.from(wrongUid.stdout.split(':')[1].trim(),'base64').toString('utf8'));
 report.childUid=0;
 const invalid={...wrongUid,stdout:'TESTLAB_PYTHON_AST_RESULT:'+Buffer.from(JSON.stringify(report)).toString('base64')};
 assert.equal(parsePythonGuestResult(invalid,options).error,'PYTHON_GUEST_RESULT_UNVERIFIED:Python guest context or cleanup mismatch');
 const wrongToolchain=guestResult();
 const altered=JSON.parse(Buffer.from(wrongToolchain.stdout.split(':')[1].trim(),'base64').toString('utf8'));
 altered.runtimeSha256='9'.repeat(64);
 const bad={...wrongToolchain,stdout:'TESTLAB_PYTHON_AST_RESULT:'+Buffer.from(JSON.stringify(altered)).toString('base64')};
 assert.match(parsePythonGuestResult(bad,options).error,/context or cleanup mismatch/);
});

test('pins the adapter worker path to the VM image contract',()=>{
 assert.throws(()=>createPythonVmExecutor({workerPath:'/tmp/user-controlled.py'}),/pinned by the guest image/);
});
