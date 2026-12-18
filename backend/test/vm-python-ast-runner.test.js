import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdtemp,readFile,readdir,rm,stat,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {readStoredReport} from '../src/core.js';
import {parsePythonGuestResult,parsePythonFlowGuestResult,parsePythonExceptionGuestResult,parsePythonScopeGuestResult,parsePythonLexicalGuestResult,parsePythonStraightGuestResult,pythonGuestArguments,createPythonVmExecutor,createPythonBoundedFlowVmExecutor,createPythonExceptionVmExecutor,createPythonScopeVmExecutor,createPythonLexicalVmExecutor,createPythonStraightVmExecutor,executeVmPythonAst} from '../src/vm-python-ast-runner.js';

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

function sealed(marker,worker,manifest,overrides={}){
 const report={
  schemaVersion:2,challenge,revisionSha256,inputVerified:true,sourcePath:path,sourceSha256,
  inventoryDigest:inventoryDigest(path),toolchainVerified:true,runtimeSha256:manifest.runtimeSha256,
  workerExitCode:0,timedOut:false,truncated:false,cleanupVerified:true,childUid:1000,childGid:1000,
  stdoutBase64:Buffer.from(JSON.stringify(worker)).toString('base64'),stderrBase64:'',
  ...overrides
 };
 return {exitCode:0,cleanupVerified:true,stdout:marker+Buffer.from(JSON.stringify(report)).toString('base64')+'\n',stderr:''};
}

test('selects only the pinned guest profile and rejects another worker command',async()=>{
 const base={kernel:'/tmp/kernel',initrd:'/tmp/initrd',payload:'/tmp/input.iso',challenge,revisionSha256};
 const astAppend=pythonGuestArguments(base)[pythonGuestArguments(base).indexOf('-append')+1];
 assert.equal(astAppend.includes('testlab_profile='),false);
 assert.match(pythonGuestArguments({...base,profile:'exception-flow'})[pythonGuestArguments({...base,profile:'bounded-flow'}).indexOf('-append')+1],/ testlab_profile=exception-flow$/);
 assert.match(pythonGuestArguments({...base,profile:'same-scope'}).at(-3),/ testlab_profile=same-scope$/);
 assert.throws(()=>pythonGuestArguments({...base,profile:'customer'}),/policy/);
 assert.throws(()=>createPythonExceptionVmExecutor({workerPath:'/tmp/user-controlled.py'}),/pinned by the guest image/);
 assert.throws(()=>createPythonScopeVmExecutor({workerPath:'/tmp/user-controlled.py'}),/pinned by the guest image/);
 assert.throws(()=>createPythonLexicalVmExecutor({workerPath:'/tmp/user-controlled.py'}),/pinned by the guest image/);
 const policy={command:'/usr/local/bin/python3',input:Buffer.from('{}'),network:'none',memoryMiB:256,cpuSeconds:10,readOnlySource:true,noSecrets:true,timeoutMs:15000,outputLimit:384*1024};
 const exception=createPythonExceptionVmExecutor({});
 assert.equal((await exception({...policy,args:['-I','-S','-B','/testlab/backend/tools/python-same-scope-loads.py']})).error,'PYTHON_VM_EXECUTION_POLICY_MISMATCH');
 const scope=createPythonScopeVmExecutor({});
 assert.equal((await scope({...policy,args:['-I','-S','-B','/testlab/backend/tools/python-exception-flow.py']})).error,'PYTHON_VM_EXECUTION_POLICY_MISMATCH');
 const lexical=createPythonLexicalVmExecutor({});
 assert.equal((await lexical({...policy,args:['-I','-S','-B','/testlab/backend/tools/python-same-scope-loads.py']})).error,'PYTHON_VM_EXECUTION_POLICY_MISMATCH');
 assert.match(pythonGuestArguments({...base,profile:'lexical-scopes'}).at(-3),/ testlab_profile=lexical-scopes$/);
});

test('accepts exception and same-scope guest evidence only on their own markers',()=>{
 const exceptionManifest={...toolchainManifest,exceptionAnalyzerSha256:'7'.repeat(64)};
 const scopeManifest={...toolchainManifest,sameScopeAnalyzerSha256:'6'.repeat(64)};
 const exceptionWorker={
  schemaVersion:1,status:'UNRESOLVED_REMAINS',executed:false,semanticAnalysis:'NOT_IMPLEMENTED',
  sourcePath:path,sourceSha256,sourceBytes:source.length,revisionSha256,language:'python',languageVersion:'3.12.8',
  analyzer:{analyzerId:'testlab-python-exception-flow',analyzerVersion:'0.1.0',analyzerSha256:exceptionManifest.exceptionAnalyzerSha256,
   grammarId:'cpython-ast',grammarVersion:'3.12.8',runtimeSha256:exceptionManifest.runtimeSha256},
  runtime:{implementation:'CPython',version:'3.12.8',uid:1000,gid:1000,runtimeSha256:exceptionManifest.runtimeSha256},
  tries:[{scope:'<module>',lineno:1,star:false,handlers:[{kind:'NAMED',names:['ValueError']}],hasElse:false,hasFinally:false,
   bodyRaises:[{kind:'INSTANCE',name:'ValueError',lineno:2,scope:'<module>',nameOverlap:true}],handlerRaises:[],elseRaises:[],finallyRaises:[]}],
  unhandledRaises:[],diagnostics:[],
  assurance:{wholeSystem:'NOT_ASSURED',proof:'NOT_A_PROOF',semanticAnalysis:'NOT_IMPLEMENTED',scope:'SINGLE_FILE',reachability:'NOT_DECIDED',executed:false,customerRunStatus:'NOT_EXECUTED'},
  coverage:{astNodesVisited:4,truncated:false,exceptions:'SYNTACTIC_HANDLER_NAMES',reachability:'NOT_DECIDED',nameOverlap:'NOT_A_CATCH_DECISION',semanticAnalysis:'NOT_IMPLEMENTED',proof:'NOT_A_PROOF',wholeSystem:'NOT_ASSURED'}
 };
 const scopeWorker={
  schemaVersion:1,status:'CLASSIFIED',executed:false,semanticAnalysis:'NOT_IMPLEMENTED',reachingDefinitions:'NOT_DECIDED',
  scope:'SAME_SCOPE_NAME_LOADS',sourcePath:path,sourceSha256,sourceBytes:source.length,revisionSha256,languageVersion:'3.12.8',
  analyzerSha256:scopeManifest.sameScopeAnalyzerSha256,
  runtime:{implementation:'CPython',version:'3.12.8',uid:1000,gid:1000},
  uses:[{name:'parameter',line:2,scopeName:'shown',scopeLine:1,classification:'BOUND_TO_PARAMETER'}]
 };
 const exceptionOptions={challenge,revisionSha256,sourcePath:path,sourceSha256,sourceBytes:source.length,toolchainManifest:exceptionManifest};
 const scopeOptions={...exceptionOptions,toolchainManifest:scopeManifest};
 const exceptionAccepted=parsePythonExceptionGuestResult(sealed('TESTLAB_PYTHON_EXCEPTION_RESULT:',exceptionWorker,exceptionManifest),exceptionOptions);
 assert.equal(exceptionAccepted.exitCode,0);
 assert.equal(exceptionAccepted.flowStatus,'UNRESOLVED_REMAINS');
 assert.equal(JSON.parse(exceptionAccepted.stdout).tries[0].bodyRaises[0].nameOverlap,true);
 const decided={...exceptionWorker,coverage:{...exceptionWorker.coverage,nameOverlap:'DECIDED'}};
 assert.match(parsePythonExceptionGuestResult(sealed('TESTLAB_PYTHON_EXCEPTION_RESULT:',decided,exceptionManifest),exceptionOptions).error,/provenance/);
 assert.notEqual(parsePythonExceptionGuestResult(sealed('TESTLAB_PYTHON_FLOW_RESULT:',exceptionWorker,exceptionManifest),exceptionOptions).exitCode,0);
 assert.notEqual(parsePythonExceptionGuestResult({...sealed('TESTLAB_PYTHON_EXCEPTION_RESULT:',exceptionWorker,exceptionManifest),cleanupVerified:false},exceptionOptions).exitCode,0);
 const scopeAccepted=parsePythonScopeGuestResult(sealed('TESTLAB_PYTHON_SCOPE_RESULT:',scopeWorker,scopeManifest),scopeOptions);
 assert.equal(scopeAccepted.exitCode,0);
 assert.equal(scopeAccepted.flowStatus,'CLASSIFIED');
 assert.equal(JSON.parse(scopeAccepted.stdout).reachingDefinitions,'NOT_DECIDED');
 const promoted={...scopeWorker,reachingDefinitions:'DECIDED'};
 assert.match(parsePythonScopeGuestResult(sealed('TESTLAB_PYTHON_SCOPE_RESULT:',promoted,scopeManifest),scopeOptions).error,/provenance/);
 const wrongUid=sealed('TESTLAB_PYTHON_SCOPE_RESULT:',{...scopeWorker,runtime:{...scopeWorker.runtime,uid:0}},scopeManifest);
 assert.match(parsePythonScopeGuestResult(wrongUid,scopeOptions).error,/context or cleanup mismatch|provenance/);
 assert.notEqual(parsePythonGuestResult(sealed('TESTLAB_PYTHON_SCOPE_RESULT:',scopeWorker,scopeManifest),scopeOptions).exitCode,0);
 const lexicalManifest={...toolchainManifest,lexicalAnalyzerSha256:'5'.repeat(64)};
 const lexicalWorker={
  schemaVersion:1,status:'CLASSIFIED',executed:false,runtimeDispatch:'NOT_EVALUATED',scope:'SINGLE_FILE_LEXICAL_SYMBOLS',
  sourcePath:path,sourceSha256,sourceBytes:source.length,revisionSha256,languageVersion:'3.12.8',
  analyzerSha256:lexicalManifest.lexicalAnalyzerSha256,
  runtime:{implementation:'CPython',version:'3.12.8',uid:1000,gid:1000},
  scopes:[{id:0,parentId:null,name:'top',kind:'module',line:0,symbols:[{
   name:'package',local:false,global:false,declaredGlobal:false,nonlocal:false,free:false,parameter:false,
   imported:true,assigned:false,referenced:true,namespace:false
  }]}]
 };
 const lexicalOptions={challenge,revisionSha256,sourcePath:path,sourceSha256,sourceBytes:source.length,toolchainManifest:lexicalManifest};
 const lexicalAccepted=parsePythonLexicalGuestResult(sealed('TESTLAB_PYTHON_LEXICAL_RESULT:',lexicalWorker,lexicalManifest),lexicalOptions);
 assert.equal(lexicalAccepted.exitCode,0);
 assert.equal(lexicalAccepted.flowStatus,'CLASSIFIED');
 const bound={...lexicalWorker,semanticAnalysis:'IMPLEMENTED'};
 assert.match(parsePythonLexicalGuestResult(sealed('TESTLAB_PYTHON_LEXICAL_RESULT:',bound,lexicalManifest),lexicalOptions).error,/provenance/);
 assert.notEqual(parsePythonScopeGuestResult(sealed('TESTLAB_PYTHON_LEXICAL_RESULT:',lexicalWorker,lexicalManifest),lexicalOptions).exitCode,0);
 const straightManifest={...toolchainManifest,straightLineAnalyzerSha256:'4'.repeat(64)};
 const straightWorker={
  schemaVersion:1,status:'CLASSIFIED',executed:false,implementationLinked:false,proof:'NOT_A_PROOF',semanticAnalysis:'NOT_IMPLEMENTED',
  reachingDefinitions:'BOUNDED_STRAIGHT_LINE_ONLY',scope:'STRAIGHT_LINE_LOCAL_DEFINITIONS',
  sourcePath:path,sourceSha256,sourceBytes:source.length,revisionSha256,languageVersion:'3.12.8',
  analyzerSha256:straightManifest.straightLineAnalyzerSha256,
  runtime:{implementation:'CPython',version:'3.12.8',uid:1000,gid:1000},
  uses:[{name:'x',line:2,column:11,scopeName:'f',scopeLine:1,classification:'UNIQUE_REACHING_DEFINITION',definition:{kind:'PARAMETER',line:1,column:6}}]
 };
 const straightOptions={challenge,revisionSha256,sourcePath:path,sourceSha256,sourceBytes:source.length,toolchainManifest:straightManifest};
 assert.equal(parsePythonStraightGuestResult(sealed('TESTLAB_PYTHON_STRAIGHT_RESULT:',straightWorker,straightManifest),straightOptions).flowStatus,'CLASSIFIED');
 const fullAnalysis={...straightWorker,reachingDefinitions:'DECIDED'};
 assert.match(parsePythonStraightGuestResult(sealed('TESTLAB_PYTHON_STRAIGHT_RESULT:',fullAnalysis,straightManifest),straightOptions).error,/provenance/);
 const {definition,...use}=straightWorker.uses[0];
 const structuredWorker={...straightWorker,schemaVersion:2,scope:'STRUCTURED_LOCAL_DEFINITIONS',
  reachingDefinitions:'BOUNDED_SYNTACTIC_CONTROL_FLOW',uses:[{...use,mayBeUnbound:false,
   definitions:[{...definition,kind:'LOOP_TARGET'}]}]};
 const receipt=sealed('TESTLAB_PYTHON_STRAIGHT_RESULT:',structuredWorker,straightManifest);
 const structuredOptions={...straightOptions,schemaVersion:2};
 assert.equal(parsePythonStraightGuestResult(receipt,structuredOptions).flowStatus,'CLASSIFIED');
 assert.match(parsePythonStraightGuestResult(receipt,straightOptions).error,/provenance/);
 assert.match(parsePythonStraightGuestResult(
  sealed('TESTLAB_PYTHON_STRAIGHT_RESULT:',straightWorker,straightManifest),structuredOptions).error,/provenance/);
 const inconsistent={...structuredWorker,uses:[{...structuredWorker.uses[0],mayBeUnbound:true}]};
 assert.match(parsePythonStraightGuestResult(
  sealed('TESTLAB_PYTHON_STRAIGHT_RESULT:',inconsistent,straightManifest),structuredOptions).error,/provenance/);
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
