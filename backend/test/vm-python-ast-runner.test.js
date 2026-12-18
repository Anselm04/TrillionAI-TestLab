import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdtemp,readFile,readdir,rm,stat,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {readStoredReport} from '../src/core.js';
import {parsePythonGuestResult,parsePythonFlowGuestResult,pythonGuestArguments,createPythonVmExecutor,createPythonBoundedFlowVmExecutor,executeVmPythonAst} from '../src/vm-python-ast-runner.js';

const hash=value=>createHash('sha256').update(value).digest('hex');
const revisionSha256='a'.repeat(64),challenge='b'.repeat(64),path='src/example.py';
const source=Buffer.from('x = 1\n'),sourceSha256=hash(source);
const toolchainManifest={
 schemaVersion:1,pythonVersion:'3.12.8',analyzerSha256:'c'.repeat(64),
 grammarSha256:'d'.repeat(64),runtimeSha256:'e'.repeat(64),
 baseImage:'python@sha256:'+'f'.repeat(64),kernelSha256:'1'.repeat(64),initrdSha256:'2'.repeat(64)
};
function inventoryDigest(path,revision=revisionSha256){
 return hash('testlab-python-source-v2\n'+revision+'\n'+JSON.stringify({path,sha256:sourceSha256,bytes:source.length})+'\n');
}
function guestResult(overrides={},sourcePath=path){
 const worker={
  schemaVersion:1,status:'PARSED',parseStatus:'PARSED',sourcePath,sourceSha256,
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
  schemaVersion:2,challenge,revisionSha256,inputVerified:true,sourcePath,sourceSha256,
  inventoryDigest:inventoryDigest(sourcePath),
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
 const wrongInventory=guestResult({inventoryDigest:inventoryDigest(path,'9'.repeat(64))});
 assert.match(parsePythonGuestResult(wrongInventory,options).error,/context or cleanup mismatch/);
});

test('pins the adapter worker path to the VM image contract',async()=>{
 assert.throws(()=>createPythonVmExecutor({workerPath:'/tmp/user-controlled.py'}),/pinned by the guest image/);
 assert.throws(()=>createPythonBoundedFlowVmExecutor({workerPath:'/tmp/user-controlled.py'}),/pinned by the guest image/);
 const flow=createPythonBoundedFlowVmExecutor({});
 const rejected=await flow({
  command:'/usr/local/bin/python3',args:['-I','-S','-B','/testlab/backend/tools/python-ast-worker.py'],
  input:Buffer.from('{}'),network:'none',memoryMiB:256,cpuSeconds:10,readOnlySource:true,noSecrets:true,
  timeoutMs:15000,outputLimit:384*1024
 });
 assert.equal(rejected.error,'PYTHON_VM_EXECUTION_POLICY_MISMATCH');
 const ast=createPythonVmExecutor({});
 const astRejected=await ast({
  command:'/usr/local/bin/python3',args:['-I','-S','-B','/testlab/backend/tools/python-bounded-flow.py'],
  input:Buffer.from('{}'),network:'none',memoryMiB:256,cpuSeconds:10,readOnlySource:true,noSecrets:true,
  timeoutMs:15000,outputLimit:384*1024
 });
 assert.equal(astRejected.error,'PYTHON_VM_EXECUTION_POLICY_MISMATCH');
});

test('accepts a bounded-flow guest result only on its own marker and flow hash',()=>{
 const flowManifest={...toolchainManifest,flowAnalyzerSha256:'7'.repeat(64)};
 const worker={
  schemaVersion:1,status:'STRUCTURED',sourcePath:path,sourceSha256,sourceBytes:source.length,revisionSha256,
  language:'python',languageVersion:'3.12.8',executed:false,semanticAnalysis:'NOT_IMPLEMENTED',
  analyzer:{analyzerId:'testlab-python-bounded-flow',analyzerVersion:'0.1.0',analyzerSha256:flowManifest.flowAnalyzerSha256,
   grammarId:'cpython-ast',grammarVersion:'3.12.8',runtimeSha256:flowManifest.runtimeSha256},
  runtime:{implementation:'CPython',version:'3.12.8',uid:1000,gid:1000,runtimeSha256:flowManifest.runtimeSha256},
  functions:[],mutations:[],properties:[],calls:[],flows:[],recursion:[],dependencies:[{requested:'math',followed:false}],
  diagnostics:[],assurance:{wholeSystem:'NOT_ASSURED',proof:'NOT_A_PROOF',semanticAnalysis:'NOT_IMPLEMENTED',executed:false,customerRunStatus:'NOT_EXECUTED'},
  coverage:{truncated:false,semanticAnalysis:'NOT_IMPLEMENTED',proof:'NOT_A_PROOF',wholeSystem:'NOT_ASSURED'}
 };
 const report={
  schemaVersion:2,challenge,revisionSha256,inputVerified:true,sourcePath:path,sourceSha256,
  inventoryDigest:inventoryDigest(path),toolchainVerified:true,runtimeSha256:flowManifest.runtimeSha256,
  workerExitCode:0,timedOut:false,truncated:false,cleanupVerified:true,childUid:1000,childGid:1000,
  stdoutBase64:Buffer.from(JSON.stringify(worker)).toString('base64'),stderrBase64:''
 };
 const encoded=Buffer.from(JSON.stringify(report)).toString('base64');
 const options={challenge,revisionSha256,sourcePath:path,sourceSha256,sourceBytes:source.length,toolchainManifest:flowManifest};
 const accepted=parsePythonFlowGuestResult({exitCode:0,cleanupVerified:true,stdout:'TESTLAB_PYTHON_FLOW_RESULT:'+encoded+'\n',stderr:''},options);
 assert.equal(accepted.flowStatus,'STRUCTURED');
 assert.notEqual(parsePythonGuestResult({exitCode:0,cleanupVerified:true,stdout:'TESTLAB_PYTHON_FLOW_RESULT:'+encoded+'\n',stderr:''},options).exitCode,0);
 const followed=JSON.parse(JSON.stringify(worker));
 followed.dependencies[0].followed=true;
 const followedReport={...report,stdoutBase64:Buffer.from(JSON.stringify(followed)).toString('base64')};
 assert.match(parsePythonFlowGuestResult({exitCode:0,cleanupVerified:true,stdout:'TESTLAB_PYTHON_FLOW_RESULT:'+Buffer.from(JSON.stringify(followedReport)).toString('base64')+'\n',stderr:''},options).error,/provenance/);
});

test('stages a fixed read-only payload and binds the logical path to the VM receipt',async t=>{
 const root=await mkdtemp(join(tmpdir(),'python-vm-staging-'));
 t.after(()=>rm(root,{recursive:true,force:true}));
 const kernel=join(root,'kernel'),initrd=join(root,'initrd');
 const workspaceRoot=join(root,'workspace'),reportRoot=join(root,'reports');
 const kernelBytes=Buffer.from('fixture kernel'),initrdBytes=Buffer.from('fixture initrd');
 await writeFile(kernel,kernelBytes,{mode:0o444});
 await writeFile(initrd,initrdBytes,{mode:0o444});
 const manifest={...toolchainManifest,kernelSha256:hash(kernelBytes),initrdSha256:hash(initrdBytes)};
 const sourcePath='nested/π example.py';
 const request=Buffer.from(JSON.stringify({
  schemaVersion:1,path:sourcePath,revisionSha256,sourceSha256,sourceBase64:source.toString('base64')
 }));
 const result=await executeVmPythonAst({
  request,toolchainManifest:manifest,kernel,initrd,workspaceRoot,reportRoot,
  async isoRunner(command,args){
   assert.equal(command,'/usr/bin/genisoimage');
   const sourceRoot=args.find(arg=>arg.startsWith('source=')).slice('source='.length);
   const manifestPath=args.find(arg=>arg.startsWith('manifest.json=')).slice('manifest.json='.length);
   const staged=join(sourceRoot,'payload.bin');
   assert.deepEqual(await readdir(sourceRoot),['payload.bin']);
   assert.deepEqual(await readFile(staged),source);
   assert.equal((await stat(staged)).mode&0o222,0);
   assert.equal((await stat(manifestPath)).mode&0o222,0);
   const stagedManifest=JSON.parse(await readFile(manifestPath,'utf8'));
   assert.equal(stagedManifest.version,2);
   assert.equal(stagedManifest.inventoryDigest,inventoryDigest(sourcePath));
   assert.deepEqual(stagedManifest.entries,[{path:sourcePath,sha256:sourceSha256,bytes:source.length}]);
   await writeFile(args[args.indexOf('-o')+1],'fixture ISO');
   return {exitCode:0,cleanupVerified:true};
  },
  async runner(command,args){
   assert.equal(command,'/usr/bin/qemu-system-x86_64');
   const append=args[args.indexOf('-append')+1];
   const issuedChallenge=append.match(/testlab_challenge=([a-f0-9]{64})/)[1];
   return guestResult({challenge:issuedChallenge},sourcePath);
  }
 });
 assert.equal(result.exitCode,0);
 assert.equal(result.cleanupVerified,true);
 assert.deepEqual(await readdir(workspaceRoot),[]);
 const report=await readStoredReport(reportRoot,result.reportId);
 assert.equal(report.sourcePath,sourcePath);
 assert.equal(report.sourceRevision,revisionSha256);
 assert.equal(report.sourceInventorySha256,inventoryDigest(sourcePath));
 assert.equal(report.parseStatus,'PARSED');
});
