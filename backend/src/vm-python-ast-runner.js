import {createHash,randomBytes,randomUUID} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {chmod,lstat,mkdir,mkdtemp,open,realpath,rm,readFile} from 'node:fs/promises';
import {isAbsolute,join,normalize} from 'node:path';
import {performance} from 'node:perf_hooks';
import {makeObservation,sealReport} from './evidence.js';
import {persistReport} from './core.js';
import {createPythonToolchainTrust} from './python-toolchain-trust.js';
import {runGuestProcess} from './guest-sandbox.js';

const sha=/^[a-f0-9]{64}$/;
const absPath=value=>typeof value==='string'&&isAbsolute(value)&&normalize(value)===value&&!/[\r\n,=\0]/.test(value);
const relativePath=value=>typeof value==='string'&&value.length>0&&value.length<=4096&&
 !value.startsWith('/')&&!value.includes('\\')&&!/[\x00-\x1f\x7f]/.test(value)&&
 Buffer.from(value,'utf8').toString('utf8')===value&&
 value.split('/').every(part=>part&&part!=='.'&&part!=='..');
const hash=value=>createHash('sha256').update(value).digest('hex');
const MAX_SOURCE_BYTES=8*1024*1024;
const MAX_WORKER_OUTPUT=384*1024;
const MAX_WORKER_ERROR=16*1024;
const WORKER_GUEST_PATH='/testlab/backend/tools/python-ast-worker.py';
const PYTHON_COMMAND='/usr/local/bin/python3';

async function protectedFileDigest(path,maxBytes){
 if(!absPath(path))throw Error('Canonical protected guest file required');
 const info=await lstat(path);
 if(!info.isFile()||info.size<1||info.size>maxBytes||(info.mode&0o222)!==0||await realpath(path)!==path)throw Error('Protected immutable guest file required');
 const h=createHash('sha256');
 for await(const bytes of createReadStream(path))h.update(bytes);
 return h.digest('hex');
}
async function privateDirectory(path){
 if(!absPath(path))throw Error('Canonical private directory required');
 await mkdir(path,{recursive:true,mode:0o700});
 const info=await lstat(path);
 if(!info.isDirectory()||info.isSymbolicLink()||info.uid!==process.getuid()||(info.mode&0o077)!==0||await realpath(path)!==path)throw Error('Private directory ownership or mode invalid');
}
function canonicalRequest(input){
 if(!Buffer.isBuffer(input)||input.length>12*1024*1024)throw Error('Python VM request limit');
 let request;
 try{request=JSON.parse(input.toString('utf8'));}catch{throw Error('Invalid Python VM request');}
 if(request?.schemaVersion!==1||!relativePath(request.path)||!sha.test(request.revisionSha256??'')||
    !sha.test(request.sourceSha256??'')||typeof request.sourceBase64!=='string')throw Error('Invalid Python VM source scope');
 const source=Buffer.from(request.sourceBase64,'base64');
 if(source.toString('base64')!==request.sourceBase64||source.length>MAX_SOURCE_BYTES||hash(source)!==request.sourceSha256)throw Error('Python VM source digest or size mismatch');
 return {request,source};
}
function sourceInventoryDigest(revisionSha256,path,sha256,bytes){
 return hash('testlab-python-source-v2\n'+revisionSha256+'\n'+JSON.stringify({path,sha256,bytes})+'\n');
}
export function pythonGuestArguments({kernel,initrd,payload,challenge,revisionSha256,acceleration='tcg'}={}){
 if(![kernel,initrd,payload].every(absPath)||!sha.test(challenge??'')||!sha.test(revisionSha256??'')||!['kvm','tcg'].includes(acceleration))throw Error('Invalid Python guest execution policy');
 return ['-no-user-config','-nodefaults','-machine','q35,accel='+acceleration,'-cpu',acceleration==='kvm'?'host':'max',
  '-m','512','-smp','1','-display','none','-monitor','none','-serial','stdio','-nic','none','-no-reboot',
  '-sandbox','on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny',
  '-kernel',kernel,'-initrd',initrd,
  '-append','rdinit=/init console=ttyS0,115200 quiet loglevel=3 panic=-1 oops=panic testlab_challenge='+challenge+' testlab_revision='+revisionSha256,
  '-drive','file='+payload+',format=raw,if=virtio,readonly=on'];
}
function decodeBase64(value,maxBytes){
 if(typeof value!=='string'||value.length>Math.ceil(maxBytes*4/3)+8)throw Error('Guest output byte limit');
 const bytes=Buffer.from(value,'base64');
 if(bytes.length>maxBytes||bytes.toString('base64')!==value)throw Error('Invalid guest output encoding');
 return bytes;
}
export function parsePythonGuestResult(processResult,{challenge,revisionSha256,sourcePath,sourceSha256,sourceBytes,toolchainManifest}={}){
 const blocked=(error,cleanup=processResult?.cleanupVerified===true)=>({exitCode:null,error,stdout:'',stderr:'',cleanupVerified:cleanup,timedOut:processResult?.timedOut===true,truncated:processResult?.truncated===true});
 if(!sha.test(challenge??'')||!sha.test(revisionSha256??'')||!relativePath(sourcePath)||!sha.test(sourceSha256??'')||
    !Number.isSafeInteger(sourceBytes)||sourceBytes<0||sourceBytes>MAX_SOURCE_BYTES)return blocked('GUEST_CONTEXT_REQUIRED');
 if(processResult?.cleanupVerified!==true||processResult.error||processResult.truncated||processResult.timedOut||processResult.exitCode!==0)return blocked('GUEST_PROCESS_OR_CLEANUP_UNCONFIRMED');
 try{
  if(typeof processResult.stdout!=='string'||Buffer.byteLength(processResult.stdout)>1024*1024)throw Error('Invalid guest serial stream');
  const lines=processResult.stdout.split(/\r?\n/).filter(line=>line.startsWith('TESTLAB_PYTHON_AST_RESULT:'));
  if(lines.length!==1)throw Error('Missing or duplicated Python AST result');
  const encoded=lines[0].slice('TESTLAB_PYTHON_AST_RESULT:'.length);
  const reportBytes=decodeBase64(encoded,768*1024);
  const report=JSON.parse(reportBytes.toString('utf8'));
  if(report.schemaVersion!==2||report.challenge!==challenge||report.revisionSha256!==revisionSha256||
     report.inputVerified!==true||report.toolchainVerified!==true||report.sourcePath!==sourcePath||
     report.sourceSha256!==sourceSha256||report.runtimeSha256!==toolchainManifest.runtimeSha256||
     report.inventoryDigest!==sourceInventoryDigest(revisionSha256,sourcePath,sourceSha256,sourceBytes)||
     report.childUid!==1000||report.childGid!==1000||report.cleanupVerified!==true||
     report.timedOut!==false||report.truncated!==false||report.workerExitCode!==0)throw Error('Python guest context or cleanup mismatch');
  const stdout=decodeBase64(report.stdoutBase64,MAX_WORKER_OUTPUT);
  const stderr=decodeBase64(report.stderrBase64,MAX_WORKER_ERROR);
  const parsed=JSON.parse(stdout.toString('utf8'));
  if(parsed.schemaVersion!==1||parsed.status!==parsed.parseStatus||
     !['PARSED','PARTIAL','FAILED','UNSUPPORTED'].includes(parsed.parseStatus)||
     parsed.sourcePath!==sourcePath||parsed.sourceSha256!==sourceSha256||parsed.sourceBytes!==sourceBytes||
     parsed.revisionSha256!==revisionSha256||parsed.language!=='python'||parsed.languageVersion!=='3.12.8'||
     parsed.analyzer?.analyzerId!=='testlab-python-ast'||parsed.analyzer?.analyzerVersion!=='0.1.0'||
     parsed.analyzer?.analyzerSha256!==toolchainManifest.analyzerSha256||
     parsed.analyzer?.grammarId!=='cpython-peg-python'||parsed.analyzer?.grammarVersion!=='3.12.8'||
     parsed.analyzer?.grammarSha256!==toolchainManifest.grammarSha256||
     parsed.analyzer?.runtimeSha256!==toolchainManifest.runtimeSha256||
     parsed.runtime?.implementation!=='CPython'||parsed.runtime?.version!=='3.12.8'||parsed.runtime?.runtimeSha256!==toolchainManifest.runtimeSha256||
     parsed.runtime?.uid!==1000||parsed.runtime?.gid!==1000||
     !Array.isArray(parsed.topLevelNodes)||!Array.isArray(parsed.symbols)||
     !Array.isArray(parsed.references)||!Array.isArray(parsed.dependencies)||
     !Array.isArray(parsed.completedCapabilities)||!Array.isArray(parsed.diagnostics)||
     typeof parsed.coverage?.truncated!=='boolean')throw Error('Python parser output provenance mismatch');
  return {exitCode:0,stdout:stdout.toString('utf8'),stderr:stderr.toString('utf8'),
   cleanupVerified:true,timedOut:false,truncated:false,parseStatus:parsed.parseStatus,
   stdoutBase64:report.stdoutBase64,stderrBase64:report.stderrBase64,serialStdout:processResult.stdout};
 }catch(error){return blocked('PYTHON_GUEST_RESULT_UNVERIFIED:'+String(error.message).slice(0,180));}
}

export async function executeVmPythonAst({
 request,toolchainManifest,kernel,initrd,workspaceRoot,reportRoot,project='python-ast-analysis',
 acceleration='tcg',signal,runner=runGuestProcess,isoRunner=runGuestProcess,
 checkCapacity=async()=>true,timeoutMs=120000
}={}){
 if(process.platform!=='linux'||process.arch!=='x64'||typeof process.getuid!=='function'||process.getuid()===0||
    !toolchainManifest||toolchainManifest.schemaVersion!==1||toolchainManifest.pythonVersion!=='3.12.8'||
    !sha.test(toolchainManifest.analyzerSha256??'')||!sha.test(toolchainManifest.grammarSha256??'')||
    !sha.test(toolchainManifest.runtimeSha256??'')||!sha.test(toolchainManifest.kernelSha256??'')||
    !sha.test(toolchainManifest.initrdSha256??'')||!/^python@sha256:[a-f0-9]{64}$/.test(toolchainManifest.baseImage??'')||
    !['tcg','kvm'].includes(acceleration)||!Number.isSafeInteger(timeoutMs)||timeoutMs<1000||timeoutMs>180000||
    typeof project!=='string'||!project.trim()||project.length>128)throw Error('Unprivileged Linux x64 Python VM and pinned toolchain required');
 const {source,request:validated}=canonicalRequest(request);
 toolchainManifest=Object.freeze({...toolchainManifest});
 await privateDirectory(workspaceRoot);
 await privateDirectory(reportRoot);
 const [kernelDigest,initrdDigest]=await Promise.all([
  protectedFileDigest(kernel,32*1024*1024),protectedFileDigest(initrd,512*1024*1024)
 ]);
 if(kernelDigest!==toolchainManifest.kernelSha256||initrdDigest!==toolchainManifest.initrdSha256)throw Error('Python guest image digest mismatch');
 const inventoryDigest=sourceInventoryDigest(validated.revisionSha256,validated.path,validated.sourceSha256,source.length);
 const challenge=randomBytes(32).toString('hex'),id=randomUUID(),startedAt=new Date().toISOString();
 let temporary=null,payload=null,payloadSha256=null,raw=null,runnerResult={exitCode:null,error:'PYTHON_VM_NOT_STARTED',stdout:'',stderr:'',cleanupVerified:false};
 let tempCleanupVerified=false,guestMilliseconds=0;
 try{
  if(signal?.aborted||await checkCapacity()!==true)throw Error('Python VM execution paused');
  temporary=await mkdtemp(join(workspaceRoot,'python-ast-'));
  await chmod(temporary,0o700);
  const sourceRoot=join(temporary,'source');
  await mkdir(sourceRoot,{mode:0o700});
  const sourcePath=join(sourceRoot,'payload.bin');
  const sourceHandle=await open(sourcePath,'wx',0o400);
  try{await sourceHandle.writeFile(source);await sourceHandle.sync();}finally{await sourceHandle.close();}
  const sourceInfo=await lstat(sourcePath);
  if(!sourceInfo.isFile()||(sourceInfo.mode&0o222)!==0||hash(await readFile(sourcePath))!==validated.sourceSha256)throw Error('Python VM source staging mismatch');
  const entry={path:validated.path,sha256:validated.sourceSha256,bytes:source.length};
  const manifest={
   version:2,revisionSha256:validated.revisionSha256,inventoryDigest,
   entries:[entry],
   toolchain:{pythonVersion:toolchainManifest.pythonVersion,analyzerSha256:toolchainManifest.analyzerSha256,
    grammarSha256:toolchainManifest.grammarSha256,runtimeSha256:toolchainManifest.runtimeSha256}
  };
  const manifestPath=join(temporary,'manifest.json');
  const manifestHandle=await open(manifestPath,'wx',0o400);
  try{await manifestHandle.writeFile(JSON.stringify(manifest));await manifestHandle.sync();}finally{await manifestHandle.close();}
  payload=join(temporary,'python-input.iso');
  const prepared=await isoRunner('/usr/bin/genisoimage',['-quiet','-R','-J','-iso-level','3','-graft-points','-o',payload,
   'source='+sourceRoot,'manifest.json='+manifestPath],{timeoutMs:30000,outputLimit:8192,signal});
  if(prepared.exitCode!==0||prepared.error||prepared.timedOut||prepared.truncated||prepared.cleanupVerified!==true)throw Error('Python VM read-only input preparation failed');
  await chmod(payload,0o400);
  const payloadInfo=await lstat(payload);
  if(!payloadInfo.isFile()||(payloadInfo.mode&0o222)!==0||payloadInfo.size<1||payloadInfo.size>16*1024*1024)throw Error('Python VM ISO size limit');
  payloadSha256=await protectedFileDigest(payload,16*1024*1024);
  if(signal?.aborted||await checkCapacity()!==true)throw Error('Python VM execution paused');
  const args=pythonGuestArguments({kernel,initrd,payload,challenge,revisionSha256:validated.revisionSha256,acceleration});
  const vmStarted=performance.now();
  raw=await runner('/usr/bin/qemu-system-x86_64',args,{timeoutMs,outputLimit:1024*1024,signal});
  guestMilliseconds=Math.max(1,Math.ceil(performance.now()-vmStarted));
  runnerResult=parsePythonGuestResult(raw,{challenge,revisionSha256:validated.revisionSha256,
   sourcePath:validated.path,sourceSha256:validated.sourceSha256,sourceBytes:source.length,toolchainManifest});
 }catch(error){
  runnerResult={exitCode:null,error:String(error.message).slice(0,256),stdout:'',stderr:'',cleanupVerified:raw?.cleanupVerified===true,timedOut:false,truncated:false};
 }finally{
  if(temporary){
   try{await rm(temporary,{recursive:true,force:true});await lstat(temporary);tempCleanupVerified=false;}
   catch(error){tempCleanupVerified=error.code==='ENOENT';}
  }else tempCleanupVerified=true;
 }
 runnerResult.cleanupVerified=runnerResult.cleanupVerified===true&&tempCleanupVerified;
 if(!tempCleanupVerified)runnerResult.error='PYTHON_VM_TEMPORARY_INPUT_CLEANUP_UNCONFIRMED';
 const parsedOutput=runnerResult.stdout?JSON.parse(runnerResult.stdout):null;
 const observation=makeObservation({
  checkId:'python-ast-worker',
  command:PYTHON_COMMAND+' -I -S -B '+WORKER_GUEST_PATH,
  runnerResult:{...runnerResult,output:(runnerResult.stdout??'')+(runnerResult.stderr??'')},
  environment:{engine:'qemu-python-ast-v1',kernelSha256:kernelDigest,initrdSha256:initrdDigest,
   baseImage:toolchainManifest.baseImage,pythonVersion:toolchainManifest.pythonVersion,
   analyzerSha256:toolchainManifest.analyzerSha256,grammarSha256:toolchainManifest.grammarSha256,
   runtimeSha256:toolchainManifest.runtimeSha256,network:'none',sourceReadOnly:true,
   childUid:1000,childGid:1000,memoryMiB:256,cpuSeconds:10,workerTimeoutMs:15000,
   parseStatus:parsedOutput?.parseStatus??null,cleanupVerified:runnerResult.cleanupVerified}
 });
 const finishedAt=new Date().toISOString();
 const report=sealReport({
  schemaVersion:1,id,project,profile:'python-ast-parse',sourceRevision:validated.revisionSha256,
  sourcePath:validated.path,sourceSha256:validated.sourceSha256,sourceInventorySha256:inventoryDigest,
  startedAt,finishedAt,status:observation.status,parseStatus:parsedOutput?.parseStatus??null,
  checks:[{name:'CPython 3.12.8 isolated parser process',status:observation.status,exitCode:observation.exitCode}],
  scope:'One immutable source file parsed as data in an unprivileged isolated VM; not a semantic correctness certificate',
  execution:{engine:'qemu-python-ast-v1',kernelSha256:kernelDigest,initrdSha256:initrdDigest,payloadSha256,
   baseImage:toolchainManifest.baseImage,network:'disabled',sourceReadOnly:true,childUid:1000,childGid:1000,
   memoryMiB:256,cpuSeconds:10,workerTimeoutMs:15000,guestMilliseconds,
   vmCleanupVerified:raw?.cleanupVerified===true,tempCleanupVerified,cleanupVerified:runnerResult.cleanupVerified},
  evidence:{output:observation.evidence.stdoutStderr,error:observation.evidence.executorError,
   stdoutBase64:runnerResult.stdoutBase64??null,stderrBase64:runnerResult.stderrBase64??null,
   serialStdout:raw?.stdout?.slice(0,1024*1024)??'',serialStderr:raw?.stderr?.slice(0,8192)??''},
  observations:[observation],productionReady:false
 });
 await persistReport(reportRoot,report);
 return {...runnerResult,reportId:id,parseStatus:parsedOutput?.parseStatus??null};
}

export function createPythonVmExecutor(options={}){
 const {toolchainManifest,toolchainTrust,toolchainApproval,workerPath=WORKER_GUEST_PATH}=options;
 if(workerPath!==WORKER_GUEST_PATH)throw Error('Python worker path is pinned by the guest image');
 const pinnedToolchain=toolchainManifest?Object.freeze({...toolchainManifest}):null;
 const authorize=toolchainTrust===undefined?null:createPythonToolchainTrust(toolchainTrust);
 const approval=toolchainApproval===undefined?null:structuredClone(toolchainApproval);
 if((authorize!==null||approval!==null)&&authorize?.(pinnedToolchain,approval)!==true)
  throw Error('Python VM toolchain approval required');
 return async function execute(optionsFromAdapter={}){
  if(authorize&&authorize(pinnedToolchain,approval)!==true)
   return {exitCode:null,error:'PYTHON_TOOLCHAIN_APPROVAL_INVALID',stdout:'',stderr:'',cleanupVerified:false};
  if(optionsFromAdapter.command!==PYTHON_COMMAND||
     JSON.stringify(optionsFromAdapter.args)!==JSON.stringify(['-I','-S','-B',WORKER_GUEST_PATH])||
     !Buffer.isBuffer(optionsFromAdapter.input)||optionsFromAdapter.network!=='none'||
     optionsFromAdapter.memoryMiB!==256||optionsFromAdapter.cpuSeconds!==10||
     optionsFromAdapter.readOnlySource!==true||optionsFromAdapter.noSecrets!==true||
     optionsFromAdapter.timeoutMs!==15000||optionsFromAdapter.outputLimit!==MAX_WORKER_OUTPUT){
   return {exitCode:null,error:'PYTHON_VM_EXECUTION_POLICY_MISMATCH',stdout:'',stderr:'',cleanupVerified:false};
  }
  return executeVmPythonAst({...options,request:optionsFromAdapter.input,signal:optionsFromAdapter.signal,toolchainManifest:pinnedToolchain});
 };
}
