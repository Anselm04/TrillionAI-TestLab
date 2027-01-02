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
const FLOW_WORKER_GUEST_PATH='/testlab/backend/tools/python-bounded-flow.py';
const EXCEPTION_WORKER_GUEST_PATH='/testlab/backend/tools/python-exception-flow.py';
const SCOPE_WORKER_GUEST_PATH='/testlab/backend/tools/python-same-scope-loads.py';
const LEXICAL_WORKER_GUEST_PATH='/testlab/backend/tools/python-lexical-scopes.py';
const STRAIGHT_WORKER_GUEST_PATH='/testlab/backend/tools/python-straight-line-definitions.py';
const PYTHON_COMMAND='/usr/local/bin/python3';
const GUEST_PROFILES=new Set(['ast','bounded-flow','exception-flow','same-scope','lexical-scopes','straight-line','runtime-fixture','runtime-project']);
const PROFILE_HASH={
  'bounded-flow':'flowAnalyzerSha256',
  'exception-flow':'exceptionAnalyzerSha256',
  'same-scope':'sameScopeAnalyzerSha256',
  'lexical-scopes':'lexicalAnalyzerSha256',
  'straight-line':'straightLineAnalyzerSha256'
};
const PROFILE_WORKER={
  ast:WORKER_GUEST_PATH,
  'runtime-fixture':'-',
  'runtime-project':'-',
  'bounded-flow':FLOW_WORKER_GUEST_PATH,
  'exception-flow':EXCEPTION_WORKER_GUEST_PATH,
  'same-scope':SCOPE_WORKER_GUEST_PATH,
  'lexical-scopes':LEXICAL_WORKER_GUEST_PATH,
  'straight-line':STRAIGHT_WORKER_GUEST_PATH
};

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
function canonicalRequest(input,profile){
 if(!Buffer.isBuffer(input)||input.length>12*1024*1024)throw Error('Python VM request limit');
 let request;
 try{request=JSON.parse(input.toString('utf8'));}catch{throw Error('Invalid Python VM request');}
 if((request?.schemaVersion!==1&&(profile!=='straight-line'||request?.schemaVersion!==2))||!relativePath(request.path)||!sha.test(request.revisionSha256??'')||
    !sha.test(request.sourceSha256??'')||typeof request.sourceBase64!=='string')throw Error('Invalid Python VM source scope');
 const source=Buffer.from(request.sourceBase64,'base64');
 if(source.toString('base64')!==request.sourceBase64||source.length>MAX_SOURCE_BYTES||hash(source)!==request.sourceSha256)throw Error('Python VM source digest or size mismatch');
 return {request,source};
}
const PROJECT_PATH=/^(?:[a-z_][a-z0-9_]*\/){0,7}[a-z_][a-z0-9_]*\.py$/;
const PROJECT_MODULE=/^(?:[a-z_][a-z0-9_]*\.){0,7}test_[a-z0-9_]+$/;
const MAX_PROJECT_BYTES=512*1024;
function canonicalProjectRequest(input){
 if(!Buffer.isBuffer(input)||input.length>1024*1024)throw Error('Python project request limit');
 let request;try{request=JSON.parse(input.toString('utf8'));}catch{throw Error('Invalid Python project request');}
 if(!request||Object.keys(request).sort().join()!=='files,revisionSha256,schemaVersion,testModule'||request.schemaVersion!==1||!sha.test(request.revisionSha256??'')||
    typeof request.testModule!=='string'||!PROJECT_MODULE.test(request.testModule)||request.testModule.length>120||
    !Array.isArray(request.files)||request.files.length<1||request.files.length>32)throw Error('Invalid Python project scope');
 const unique=new Set();let total=0;
 const files=request.files.map(row=>{
  if(!row||Object.keys(row).sort().join()!=='path,sourceBase64,sourceSha256'||typeof row.path!=='string'||row.path.length>120||!PROJECT_PATH.test(row.path)||unique.has(row.path)||
     !sha.test(row.sourceSha256??'')||typeof row.sourceBase64!=='string'||row.sourceBase64.length>90000)throw Error('Invalid Python project source');
  unique.add(row.path);const source=Buffer.from(row.sourceBase64,'base64');total+=source.length;
  if(source.toString('base64')!==row.sourceBase64||source.length>65536||total>MAX_PROJECT_BYTES||hash(source)!==row.sourceSha256)throw Error('Python project source digest or budget mismatch');
  return {path:row.path,sha256:row.sourceSha256,bytes:source.length,source};
 }).sort((a,b)=>Buffer.compare(Buffer.from(a.path),Buffer.from(b.path)));
 const selected=request.testModule.replaceAll('.','/')+'.py';
 const entry=files.find(row=>row.path===selected);if(!entry)throw Error('Python project test module missing');
 const entries=files.map(({path,sha256,bytes})=>({path,sha256,bytes}));
 const inventoryDigest=hash('testlab-python-project-v1\n'+request.revisionSha256+'\n'+JSON.stringify({testModule:request.testModule,entries})+'\n');
 return {request:{revisionSha256:request.revisionSha256,path:entry.path,sourceSha256:entry.sha256,testModule:request.testModule,schemaVersion:1},source:entry.source,files,entries,inventoryDigest};
}
// Enrollment binds a trusted operator-selected immutable project and expected
// test count. No unapproved source or command is accepted by the executor.
export function registerPythonProjectFixture(request,{expectedTests}={}){
 const project=canonicalProjectRequest(request);
 if(!Number.isSafeInteger(expectedTests)||expectedTests<1||expectedTests>1000)throw Error('Approved Python project fixture test count required');
 return Object.freeze({revisionSha256:project.request.revisionSha256,testModule:project.request.testModule,inventoryDigest:project.inventoryDigest,expectedTests});
}
function projectApproval(project,approval){
 if(!approval||approval.revisionSha256!==project.request.revisionSha256||approval.testModule!==project.request.testModule||approval.inventoryDigest!==project.inventoryDigest||
    !Number.isSafeInteger(approval.expectedTests)||approval.expectedTests<1||approval.expectedTests>1000)throw Error('Approved Python project fixture scope required');
 return Object.freeze({revisionSha256:approval.revisionSha256,testModule:approval.testModule,inventoryDigest:approval.inventoryDigest,expectedTests:approval.expectedTests});
}
export function canonicalPythonProjectTestSummary(summary,runtimeProject){
 const counters=['testsRun','failures','errors','skipped','expectedFailures','unexpectedSuccesses'];
 if(!summary||Object.keys(summary).sort().join()!==['schemaVersion','testModule',...counters].sort().join()||summary.schemaVersion!==1||summary.testModule!==runtimeProject.testModule||
    counters.some(key=>!Number.isSafeInteger(summary[key])||summary[key]<0||summary[key]>1000)||summary.testsRun!==runtimeProject.expectedTests||summary.skipped!==0||summary.expectedFailures!==0||
    summary.failures+summary.errors+summary.unexpectedSuccesses>summary.testsRun)throw Error('Incomplete or inconsistent project test count');
 const passed=summary.failures+summary.errors+summary.unexpectedSuccesses===0;
 return {passed,testSummary:{schemaVersion:1,testModule:summary.testModule,...Object.fromEntries(counters.map(key=>[key,summary[key]]))}};
}
export function parsePythonProjectGuestResult(processResult,{challenge,toolchainManifest,runtimeProject}={}){
 const blocked=error=>({exitCode:null,error,stdout:'',stderr:'',cleanupVerified:false,timedOut:processResult?.timedOut===true,truncated:processResult?.truncated===true});
 if(!sha.test(challenge??'')||!sha.test(runtimeProject?.revisionSha256??'')||!sha.test(runtimeProject?.inventoryDigest??'')||!PROJECT_MODULE.test(runtimeProject?.testModule??'')||!Number.isSafeInteger(runtimeProject?.expectedTests)||runtimeProject.expectedTests<1||runtimeProject.expectedTests>1000||!sha.test(toolchainManifest?.runtimeSha256??''))return blocked('PROJECT_GUEST_CONTEXT_REQUIRED');
 if(processResult?.cleanupVerified!==true||processResult.error||processResult.truncated||processResult.timedOut||processResult.exitCode!==0)return blocked('PROJECT_GUEST_PROCESS_OR_CLEANUP_UNCONFIRMED');
 try{
  if(typeof processResult.stdout!=='string'||Buffer.byteLength(processResult.stdout)>1024*1024)throw Error('Invalid project guest serial stream');
  const prefix='TESTLAB_PYTHON_PROJECT_RESULT:',lines=processResult.stdout.split(/\r?\n/).filter(line=>line.startsWith(prefix));
  if(lines.length!==1)throw Error('Missing or duplicate project result');
  const report=JSON.parse(decodeBase64(lines[0].slice(prefix.length),768*1024).toString('utf8'));
  if(report.challenge===challenge&&report.revisionSha256===runtimeProject.revisionSha256&&report.inputVerified===false&&typeof report.error==='string'&&/^[A-Za-z][A-Za-z0-9_]{0,95}$/.test(report.error))throw Error('Guest supervisor: '+report.error);
  if(report.schemaVersion!==3||report.challenge!==challenge||report.revisionSha256!==runtimeProject.revisionSha256||report.inventoryDigest!==runtimeProject.inventoryDigest||report.testModule!==runtimeProject.testModule||
     report.inputVerified!==true||report.toolchainVerified!==true||report.runtimeSha256!==toolchainManifest.runtimeSha256||report.childUid!==1000||report.childGid!==1000||report.cleanupVerified!==true||report.timedOut!==false||report.truncated!==false||![0,1].includes(report.workerExitCode))throw Error('Project guest scope or cleanup mismatch');
  const stdout=decodeBase64(report.stdoutBase64,MAX_WORKER_OUTPUT),stderr=decodeBase64(report.stderrBase64,MAX_WORKER_ERROR);
  if(stderr.length)throw Error('Unexpected project test stderr');
  const summary=JSON.parse(stdout.toString('utf8'));
  const {passed,testSummary}=canonicalPythonProjectTestSummary(summary,runtimeProject);
  if(stdout.toString('utf8')!==JSON.stringify(testSummary)+'\n')throw Error('Unexpected project test output framing');
  if(report.workerExitCode!==(passed?0:1))throw Error('Project exit disagrees with test summary');
  const result={projectStatus:passed?'TESTS_PASSED':'TESTS_FAILED',testSummary,projectApprovalSha256:hash(JSON.stringify(runtimeProject)),proof:'NOT_A_PROOF'};
  return {exitCode:passed?0:1,stdout:JSON.stringify(result),stderr:'',...result,cleanupVerified:true,timedOut:false,truncated:false,stdoutBase64:report.stdoutBase64,stderrBase64:report.stderrBase64};
 }catch(error){return blocked('PYTHON_PROJECT_RESULT_UNVERIFIED:'+String(error.message).slice(0,180));}
}

function sourceInventoryDigest(revisionSha256,path,sha256,bytes){
 return hash('testlab-python-source-v2\n'+revisionSha256+'\n'+JSON.stringify({path,sha256,bytes})+'\n');
}
export function pythonGuestArguments({kernel,initrd,payload,challenge,revisionSha256,acceleration='tcg',profile='ast'}={}){
 if(![kernel,initrd,payload].every(absPath)||!sha.test(challenge??'')||!sha.test(revisionSha256??'')||!['kvm','tcg'].includes(acceleration)||
    !GUEST_PROFILES.has(profile))throw Error('Invalid Python guest execution policy');
 const selector=profile==='ast'?'':' testlab_profile='+profile;
 return ['-no-user-config','-nodefaults','-machine','q35,accel='+acceleration,'-cpu',acceleration==='kvm'?'host':'max',
  '-m','512','-smp','1','-display','none','-monitor','none','-serial','stdio','-nic','none','-no-reboot',
  '-sandbox','on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny',
  '-kernel',kernel,'-initrd',initrd,
  '-append','rdinit=/init console=ttyS0,115200 quiet loglevel=3 panic=-1 oops=panic testlab_challenge='+challenge+' testlab_revision='+revisionSha256+selector,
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

// Operator-approved, single-file behavioral fixtures. An observed exit code
// alone is never a successful behavioral result; compare exact output bytes.
function runtimeFixtureScope(fixture, {revisionSha256,path,sourceSha256}){
 if(!fixture||fixture.revisionSha256!==revisionSha256||fixture.path!==path||fixture.sourceSha256!==sourceSha256||
    !sha.test(revisionSha256??'')||!relativePath(path)||!sha.test(sourceSha256??'')||
    !Number.isInteger(fixture.expectedExitCode)||fixture.expectedExitCode<0||fixture.expectedExitCode>255)
  throw Error('Approved Python runtime fixture scope required');
 decodeBase64(fixture.expectedStdoutBase64,MAX_WORKER_OUTPUT);
 decodeBase64(fixture.expectedStderrBase64,MAX_WORKER_ERROR);
 return Object.freeze({revisionSha256,path,sourceSha256,expectedExitCode:fixture.expectedExitCode,
  expectedStdoutBase64:fixture.expectedStdoutBase64,expectedStderrBase64:fixture.expectedStderrBase64});
}
export function parsePythonRuntimeGuestResult(processResult,{challenge,revisionSha256,sourcePath,sourceSha256,sourceBytes,toolchainManifest,runtimeFixture}={}){
 const blocked=error=>({exitCode:null,error,stdout:'',stderr:'',cleanupVerified:false,
  timedOut:processResult?.timedOut===true,truncated:processResult?.truncated===true});
 if(!sha.test(challenge??'')||!Number.isSafeInteger(sourceBytes)||sourceBytes<0||sourceBytes>MAX_SOURCE_BYTES||
    !sha.test(toolchainManifest?.runtimeSha256??''))return blocked('GUEST_CONTEXT_REQUIRED');
 if(processResult?.cleanupVerified!==true||processResult.error||processResult.truncated||processResult.timedOut||processResult.exitCode!==0)
  return blocked('GUEST_PROCESS_OR_CLEANUP_UNCONFIRMED');
 try{
  const fixture=runtimeFixtureScope(runtimeFixture,{revisionSha256,path:sourcePath,sourceSha256});
  if(typeof processResult.stdout!=='string'||Buffer.byteLength(processResult.stdout)>1024*1024)throw Error('Invalid guest serial stream');
  const prefix='TESTLAB_PYTHON_RUNTIME_RESULT:';
  const lines=processResult.stdout.split(/\r?\n/).filter(line=>line.startsWith(prefix));
  if(lines.length!==1)throw Error('Missing or duplicate runtime result');
  const report=JSON.parse(decodeBase64(lines[0].slice(prefix.length),768*1024).toString('utf8'));
  if(report.schemaVersion!==2||report.challenge!==challenge||report.revisionSha256!==revisionSha256||
     report.inputVerified!==true||report.toolchainVerified!==true||report.sourcePath!==sourcePath||
     report.sourceSha256!==sourceSha256||report.runtimeSha256!==toolchainManifest.runtimeSha256||
     report.inventoryDigest!==sourceInventoryDigest(revisionSha256,sourcePath,sourceSha256,sourceBytes)||
     report.childUid!==1000||report.childGid!==1000||report.cleanupVerified!==true||
     typeof report.timedOut!=='boolean'||typeof report.truncated!=='boolean')throw Error('Runtime context or cleanup mismatch');
  const stdout=decodeBase64(report.stdoutBase64,MAX_WORKER_OUTPUT);
  const stderr=decodeBase64(report.stderrBase64,MAX_WORKER_ERROR);
  if(report.timedOut||report.truncated) return {...blocked('PYTHON_RUNTIME_LIMIT_EXCEEDED'),
   timedOut:report.timedOut,truncated:report.truncated,cleanupVerified:true};
  if(!Number.isInteger(report.workerExitCode)||report.workerExitCode<0||report.workerExitCode>255)
   throw Error('Runtime exit not observed');
  const matches=report.workerExitCode===fixture.expectedExitCode&&
   stdout.equals(Buffer.from(fixture.expectedStdoutBase64,'base64'))&&stderr.equals(Buffer.from(fixture.expectedStderrBase64,'base64'));
  const summary={schemaVersion:1,guestExitCode:report.workerExitCode,oracleSha256:hash(JSON.stringify(fixture)),
   behaviorStatus:matches?'MATCHED_EXPECTED_BEHAVIOR':'BEHAVIOR_MISMATCH',proof:'NOT_A_PROOF'};
  return {exitCode:matches?0:1,stdout:JSON.stringify(summary),stderr:'',...summary,
   cleanupVerified:true,timedOut:false,truncated:false,stdoutBase64:report.stdoutBase64,stderrBase64:report.stderrBase64};
 }catch(error){return blocked('PYTHON_RUNTIME_RESULT_UNVERIFIED:'+String(error.message).slice(0,180));}
}

const flowStatuses=new Set(['STRUCTURED','UNRESOLVED_REMAINS','FAILED','TRUNCATED']);
export function parsePythonFlowGuestResult(processResult,{challenge,revisionSha256,sourcePath,sourceSha256,sourceBytes,toolchainManifest}={}){
 const blocked=(error,cleanup=processResult?.cleanupVerified===true)=>({exitCode:null,error,stdout:'',stderr:'',cleanupVerified:cleanup,timedOut:processResult?.timedOut===true,truncated:processResult?.truncated===true});
 if(!sha.test(challenge??'')||!sha.test(revisionSha256??'')||!relativePath(sourcePath)||!sha.test(sourceSha256??'')||
    !Number.isSafeInteger(sourceBytes)||sourceBytes<0||sourceBytes>MAX_SOURCE_BYTES||!sha.test(toolchainManifest?.flowAnalyzerSha256??''))return blocked('GUEST_CONTEXT_REQUIRED');
 if(processResult?.cleanupVerified!==true||processResult.error||processResult.truncated||processResult.timedOut||processResult.exitCode!==0)return blocked('GUEST_PROCESS_OR_CLEANUP_UNCONFIRMED');
 try{
  if(typeof processResult.stdout!=='string'||Buffer.byteLength(processResult.stdout)>1024*1024)throw Error('Invalid guest serial stream');
  const lines=processResult.stdout.split(/\r?\n/).filter(line=>line.startsWith('TESTLAB_PYTHON_FLOW_RESULT:'));
  if(lines.length!==1)throw Error('Missing or duplicated Python flow result');
  const reportBytes=decodeBase64(lines[0].slice('TESTLAB_PYTHON_FLOW_RESULT:'.length),768*1024);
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
  if(parsed.schemaVersion!==1||!flowStatuses.has(parsed.status)||parsed.executed!==false||parsed.semanticAnalysis!=='NOT_IMPLEMENTED'||
     parsed.sourcePath!==sourcePath||parsed.sourceSha256!==sourceSha256||parsed.sourceBytes!==sourceBytes||
     parsed.revisionSha256!==revisionSha256||parsed.language!=='python'||parsed.languageVersion!=='3.12.8'||
     parsed.analyzer?.analyzerId!=='testlab-python-bounded-flow'||parsed.analyzer?.analyzerVersion!=='0.1.0'||
     parsed.analyzer?.analyzerSha256!==toolchainManifest.flowAnalyzerSha256||
     parsed.analyzer?.grammarId!=='cpython-ast'||parsed.analyzer?.grammarVersion!=='3.12.8'||
     parsed.analyzer?.runtimeSha256!==toolchainManifest.runtimeSha256||
     parsed.runtime?.implementation!=='CPython'||parsed.runtime?.version!=='3.12.8'||parsed.runtime?.runtimeSha256!==toolchainManifest.runtimeSha256||
     parsed.runtime?.uid!==1000||parsed.runtime?.gid!==1000||
     parsed.assurance?.wholeSystem!=='NOT_ASSURED'||parsed.assurance?.proof!=='NOT_A_PROOF'||
     parsed.assurance?.semanticAnalysis!=='NOT_IMPLEMENTED'||parsed.assurance?.executed!==false||
     parsed.assurance?.customerRunStatus!=='NOT_EXECUTED'||
     parsed.coverage?.semanticAnalysis!=='NOT_IMPLEMENTED'||parsed.coverage?.proof!=='NOT_A_PROOF'||
     parsed.coverage?.wholeSystem!=='NOT_ASSURED'||typeof parsed.coverage?.truncated!=='boolean'||
     !Array.isArray(parsed.functions)||parsed.functions.length>2000||!Array.isArray(parsed.mutations)||parsed.mutations.length>8000||
     !Array.isArray(parsed.properties)||parsed.properties.length>8000||!Array.isArray(parsed.calls)||parsed.calls.length>8000||
     !Array.isArray(parsed.flows)||parsed.flows.length>8000||!Array.isArray(parsed.recursion)||parsed.recursion.length>2000||
     !Array.isArray(parsed.dependencies)||parsed.dependencies.length>50000||!Array.isArray(parsed.diagnostics)||parsed.diagnostics.length>20||
     parsed.dependencies.some(item=>item?.followed!==false))throw Error('Python flow output provenance mismatch');
  return {exitCode:0,stdout:stdout.toString('utf8'),stderr:stderr.toString('utf8'),
   cleanupVerified:true,timedOut:false,truncated:false,flowStatus:parsed.status,
   stdoutBase64:report.stdoutBase64,stderrBase64:report.stderrBase64,serialStdout:processResult.stdout};
 }catch(error){return blocked('PYTHON_GUEST_RESULT_UNVERIFIED:'+String(error.message).slice(0,180));}
}

function guestEnvelope(processResult,context,marker,hashField){
 const blocked=(error,cleanup=processResult?.cleanupVerified===true)=>({blocked:true,value:{exitCode:null,error,stdout:'',stderr:'',cleanupVerified:cleanup,timedOut:processResult?.timedOut===true,truncated:processResult?.truncated===true}});
 const {challenge,revisionSha256,sourcePath,sourceSha256,sourceBytes,toolchainManifest}=context;
 if(!sha.test(challenge??'')||!sha.test(revisionSha256??'')||!relativePath(sourcePath)||!sha.test(sourceSha256??'')||
    !Number.isSafeInteger(sourceBytes)||sourceBytes<0||sourceBytes>MAX_SOURCE_BYTES||!sha.test(toolchainManifest?.[hashField]??''))return blocked('GUEST_CONTEXT_REQUIRED');
 if(processResult?.cleanupVerified!==true||processResult.error||processResult.truncated||processResult.timedOut||processResult.exitCode!==0)return blocked('GUEST_PROCESS_OR_CLEANUP_UNCONFIRMED');
 if(typeof processResult.stdout!=='string'||Buffer.byteLength(processResult.stdout)>1024*1024)throw Error('Invalid guest serial stream');
 const lines=processResult.stdout.split(/\r?\n/).filter(line=>line.startsWith(marker));
 if(lines.length!==1)throw Error('Missing or duplicated Python guest result');
 const reportBytes=decodeBase64(lines[0].slice(marker.length),768*1024);
 const report=JSON.parse(reportBytes.toString('utf8'));
 if(report.schemaVersion!==2||report.challenge!==challenge||report.revisionSha256!==revisionSha256||
    report.inputVerified!==true||report.toolchainVerified!==true||report.sourcePath!==sourcePath||
    report.sourceSha256!==sourceSha256||report.runtimeSha256!==toolchainManifest.runtimeSha256||
    report.inventoryDigest!==sourceInventoryDigest(revisionSha256,sourcePath,sourceSha256,sourceBytes)||
    report.childUid!==1000||report.childGid!==1000||report.cleanupVerified!==true||
    report.timedOut!==false||report.truncated!==false||report.workerExitCode!==0)throw Error('Python guest context or cleanup mismatch');
 const stdout=decodeBase64(report.stdoutBase64,MAX_WORKER_OUTPUT);
 const stderr=decodeBase64(report.stderrBase64,MAX_WORKER_ERROR);
 return {stdout,stderr,report,parsed:JSON.parse(stdout.toString('utf8'))};
}
function guestSuccess(envelope,status){
 return {exitCode:0,stdout:envelope.stdout.toString('utf8'),stderr:envelope.stderr.toString('utf8'),
  cleanupVerified:true,timedOut:false,truncated:false,flowStatus:status,
  stdoutBase64:envelope.report.stdoutBase64,stderrBase64:envelope.report.stderrBase64,serialStdout:undefined};
}

const exceptionStatuses=new Set(['STRUCTURED','UNRESOLVED_REMAINS','FAILED','TRUNCATED']);
export function parsePythonExceptionGuestResult(processResult,context={}){
 try{
  const opened=guestEnvelope(processResult,context,'TESTLAB_PYTHON_EXCEPTION_RESULT:','exceptionAnalyzerSha256');
  if(opened.blocked)return opened.value;
  const {parsed}=opened;
  const manifest=context.toolchainManifest;
  if(parsed.schemaVersion!==1||!exceptionStatuses.has(parsed.status)||parsed.executed!==false||parsed.semanticAnalysis!=='NOT_IMPLEMENTED'||
     parsed.sourcePath!==context.sourcePath||parsed.sourceSha256!==context.sourceSha256||parsed.sourceBytes!==context.sourceBytes||
     parsed.revisionSha256!==context.revisionSha256||parsed.language!=='python'||parsed.languageVersion!=='3.12.8'||
     parsed.analyzer?.analyzerId!=='testlab-python-exception-flow'||parsed.analyzer?.analyzerVersion!=='0.1.0'||
     parsed.analyzer?.analyzerSha256!==manifest.exceptionAnalyzerSha256||parsed.analyzer?.grammarId!=='cpython-ast'||
     parsed.analyzer?.grammarVersion!=='3.12.8'||parsed.analyzer?.runtimeSha256!==manifest.runtimeSha256||
     parsed.runtime?.implementation!=='CPython'||parsed.runtime?.version!=='3.12.8'||parsed.runtime?.uid!==1000||parsed.runtime?.gid!==1000||
     parsed.runtime?.runtimeSha256!==manifest.runtimeSha256||
     parsed.assurance?.wholeSystem!=='NOT_ASSURED'||parsed.assurance?.proof!=='NOT_A_PROOF'||
     parsed.assurance?.semanticAnalysis!=='NOT_IMPLEMENTED'||parsed.assurance?.reachability!=='NOT_DECIDED'||
     parsed.assurance?.executed!==false||parsed.assurance?.customerRunStatus!=='NOT_EXECUTED'||
     parsed.assurance?.scope!=='SINGLE_FILE'||parsed.coverage?.nameOverlap!=='NOT_A_CATCH_DECISION'||
     parsed.coverage?.exceptions!=='SYNTACTIC_HANDLER_NAMES'||
     parsed.coverage?.reachability!=='NOT_DECIDED'||parsed.coverage?.semanticAnalysis!=='NOT_IMPLEMENTED'||
     parsed.coverage?.proof!=='NOT_A_PROOF'||parsed.coverage?.wholeSystem!=='NOT_ASSURED'||
     typeof parsed.coverage?.truncated!=='boolean'||!Array.isArray(parsed.tries)||parsed.tries.length>8000||
     !Array.isArray(parsed.unhandledRaises)||parsed.unhandledRaises.length>8000||
     !Array.isArray(parsed.diagnostics)||parsed.diagnostics.length>20)throw Error('Python exception output provenance mismatch');
  const success=guestSuccess(opened,parsed.status);
  success.serialStdout=processResult.stdout;
  return success;
 }catch(error){
  return {exitCode:null,error:'PYTHON_GUEST_RESULT_UNVERIFIED:'+String(error.message).slice(0,180),stdout:'',stderr:'',
   cleanupVerified:processResult?.cleanupVerified===true,timedOut:processResult?.timedOut===true,truncated:processResult?.truncated===true};
 }
}

const scopeStatuses=new Set(['CLASSIFIED','UNMODELED_SCOPE','FAILED','TRUNCATED']);
const scopeClasses=new Set(['BOUND_TO_PARAMETER','REACHING_DEFINITION_NOT_DECIDED','OUTSIDE_SCOPE_UNRESOLVED']);
export function parsePythonScopeGuestResult(processResult,context={}){
 try{
  const opened=guestEnvelope(processResult,context,'TESTLAB_PYTHON_SCOPE_RESULT:','sameScopeAnalyzerSha256');
  if(opened.blocked)return opened.value;
  const {parsed}=opened;
  if(parsed.schemaVersion!==1||!scopeStatuses.has(parsed.status)||parsed.executed!==false||
     parsed.semanticAnalysis!=='NOT_IMPLEMENTED'||parsed.reachingDefinitions!=='NOT_DECIDED'||
     parsed.scope!=='SAME_SCOPE_NAME_LOADS'||parsed.analyzerSha256!==context.toolchainManifest.sameScopeAnalyzerSha256||
     parsed.sourcePath!==context.sourcePath||parsed.sourceSha256!==context.sourceSha256||parsed.sourceBytes!==context.sourceBytes||
     parsed.revisionSha256!==context.revisionSha256||parsed.languageVersion!=='3.12.8'||
     parsed.runtime?.implementation!=='CPython'||parsed.runtime?.version!=='3.12.8'||
     parsed.runtime?.uid!==1000||parsed.runtime?.gid!==1000||!Array.isArray(parsed.uses)||parsed.uses.length>1024||
     parsed.uses.some(item=>typeof item?.name!=='string'||!item.name||item.name.length>512||
      !Number.isSafeInteger(item.line)||item.line<1||typeof item.scopeName!=='string'||!item.scopeName||
      !Number.isSafeInteger(item.scopeLine)||item.scopeLine<1||!scopeClasses.has(item.classification))){
   throw Error('Python same-scope output provenance mismatch');
  }
  const success=guestSuccess(opened,parsed.status);
  success.serialStdout=processResult.stdout;
  return success;
 }catch(error){
  return {exitCode:null,error:'PYTHON_GUEST_RESULT_UNVERIFIED:'+String(error.message).slice(0,180),stdout:'',stderr:'',
   cleanupVerified:processResult?.cleanupVerified===true,timedOut:processResult?.timedOut===true,truncated:processResult?.truncated===true};
 }
}

const lexicalStatuses=new Set(['CLASSIFIED','FAILED','TRUNCATED']);
const lexicalKinds=new Set(['module','function','class','annotation','type']);
const lexicalFlags=['local','global','declaredGlobal','nonlocal','free','parameter','imported','assigned','referenced','namespace'];
function lexicalScopesOk(scopes,status){
 if(!Array.isArray(scopes)||scopes.length>2048)return false;
 if(status==='CLASSIFIED'&&scopes.length<1)return false;
 if(status!=='CLASSIFIED'&&scopes.length!==0)return false;
 let symbols=0;
 return scopes.every((scope,index)=>{
  if(!scope||scope.id!==index||(scope.parentId!==null&&(!Number.isSafeInteger(scope.parentId)||scope.parentId<0||scope.parentId>=index))||
     typeof scope.name!=='string'||!scope.name||scope.name.length>512||!lexicalKinds.has(scope.kind)||
     !Number.isSafeInteger(scope.line)||scope.line<0||!Array.isArray(scope.symbols))return false;
  symbols+=scope.symbols.length;
  if(symbols>16384)return false;
  return scope.symbols.every(item=>typeof item?.name==='string'&&item.name.length>0&&item.name.length<=512&&
   lexicalFlags.every(flag=>typeof item[flag]==='boolean'));
 });
}
export function parsePythonLexicalGuestResult(processResult,context={}){
 try{
  const opened=guestEnvelope(processResult,context,'TESTLAB_PYTHON_LEXICAL_RESULT:','lexicalAnalyzerSha256');
  if(opened.blocked)return opened.value;
  const {parsed}=opened;
  if(parsed.schemaVersion!==1||!lexicalStatuses.has(parsed.status)||parsed.executed!==false||
     parsed.runtimeDispatch!=='NOT_EVALUATED'||parsed.scope!=='SINGLE_FILE_LEXICAL_SYMBOLS'||
     (parsed.semanticAnalysis!==undefined&&parsed.semanticAnalysis!=='NOT_IMPLEMENTED')||
     parsed.analyzerSha256!==context.toolchainManifest.lexicalAnalyzerSha256||
     parsed.sourcePath!==context.sourcePath||parsed.sourceSha256!==context.sourceSha256||parsed.sourceBytes!==context.sourceBytes||
     parsed.revisionSha256!==context.revisionSha256||parsed.languageVersion!=='3.12.8'||
     parsed.runtime?.implementation!=='CPython'||parsed.runtime?.version!=='3.12.8'||
     parsed.runtime?.uid!==1000||parsed.runtime?.gid!==1000||!lexicalScopesOk(parsed.scopes,parsed.status)){
   throw Error('Python lexical output provenance mismatch');
  }
  const success=guestSuccess(opened,parsed.status);
  success.serialStdout=processResult.stdout;
  return success;
 }catch(error){
  return {exitCode:null,error:'PYTHON_GUEST_RESULT_UNVERIFIED:'+String(error.message).slice(0,180),stdout:'',stderr:'',
   cleanupVerified:processResult?.cleanupVerified===true,timedOut:processResult?.timedOut===true,truncated:processResult?.truncated===true};
 }
}

const straightStatuses=new Set(['CLASSIFIED','UNMODELED_SCOPE','FAILED','TRUNCATED']);
function straightDefinitionOk(definition,structured){
 return definition&&(definition.kind==='PARAMETER'||definition.kind==='ASSIGNMENT'||(structured&&definition.kind==='LOOP_TARGET'))&&
  Number.isSafeInteger(definition.line)&&definition.line>0&&Number.isSafeInteger(definition.column)&&definition.column>=0;
}
function structuredUseOk(item){
 const {definitions,mayBeUnbound}=item;
 if(!Array.isArray(definitions)||!definitions.every(definition=>straightDefinitionOk(definition,true)))return false;
 for(let index=1;index<definitions.length;index++){
  const previous=definitions[index-1],current=definitions[index];
  if(previous.line>current.line||(previous.line===current.line&&previous.column>=current.column))return false;
 }
 switch(item.classification){
  case 'OUTSIDE_SCOPE_UNRESOLVED':return definitions.length===0&&mayBeUnbound===null;
  case 'LOCAL_BEFORE_DEFINITION':return definitions.length===0&&mayBeUnbound===true;
  case 'POSSIBLY_UNBOUND_LOCAL':return definitions.length>0&&mayBeUnbound===true;
  case 'UNIQUE_REACHING_DEFINITION':return definitions.length===1&&mayBeUnbound===false;
  case 'MULTIPLE_REACHING_DEFINITIONS':return definitions.length>1&&mayBeUnbound===false;
  default:return false;
 }
}
export function straightUsesOk(uses,status,schemaVersion){
 if(!Array.isArray(uses)||uses.length>1024)return false;
 if(status!=='CLASSIFIED'&&uses.length!==0)return false;
 return uses.every(item=>{
  if(typeof item?.name!=='string'||!item.name||item.name.length>512||!Number.isSafeInteger(item.line)||item.line<1||
     !Number.isSafeInteger(item.column)||item.column<0||typeof item.scopeName!=='string'||!item.scopeName||item.scopeName.length>512||
     !Number.isSafeInteger(item.scopeLine)||item.scopeLine<1)return false;
  if(schemaVersion===2)return structuredUseOk(item);
  if(item.classification==='UNIQUE_REACHING_DEFINITION')return straightDefinitionOk(item.definition,false);
  return (item.classification==='LOCAL_BEFORE_DEFINITION'||item.classification==='OUTSIDE_SCOPE_UNRESOLVED')&&item.definition===null;
 });
}
export function parsePythonStraightGuestResult(processResult,context={}){
 try{
  const opened=guestEnvelope(processResult,context,'TESTLAB_PYTHON_STRAIGHT_RESULT:','straightLineAnalyzerSha256');
  if(opened.blocked)return opened.value;
  const {parsed}=opened;
  const schemaVersion=context.schemaVersion??1;
  const structured=schemaVersion===2;
  const scope=structured?'STRUCTURED_LOCAL_DEFINITIONS':'STRAIGHT_LINE_LOCAL_DEFINITIONS';
  const reaching=parsed.status==='CLASSIFIED'
   ?(structured?'BOUNDED_SYNTACTIC_CONTROL_FLOW':'BOUNDED_STRAIGHT_LINE_ONLY'):'NOT_DECIDED';
  if(parsed.schemaVersion!==schemaVersion||!straightStatuses.has(parsed.status)||parsed.executed!==false||
     parsed.implementationLinked!==false||parsed.proof!=='NOT_A_PROOF'||parsed.semanticAnalysis!=='NOT_IMPLEMENTED'||
     parsed.reachingDefinitions!==reaching||parsed.scope!==scope||
     parsed.analyzerSha256!==context.toolchainManifest.straightLineAnalyzerSha256||
     parsed.sourcePath!==context.sourcePath||parsed.sourceSha256!==context.sourceSha256||parsed.sourceBytes!==context.sourceBytes||
     parsed.revisionSha256!==context.revisionSha256||parsed.languageVersion!=='3.12.8'||
     parsed.runtime?.implementation!=='CPython'||parsed.runtime?.version!=='3.12.8'||
     parsed.runtime?.uid!==1000||parsed.runtime?.gid!==1000||!straightUsesOk(parsed.uses,parsed.status,schemaVersion)){
   throw Error('Python straight-line output provenance mismatch');
  }
  const success=guestSuccess(opened,parsed.status);
  success.serialStdout=processResult.stdout;
  return success;
 }catch(error){
  return {exitCode:null,error:'PYTHON_GUEST_RESULT_UNVERIFIED:'+String(error.message).slice(0,180),stdout:'',stderr:'',
   cleanupVerified:processResult?.cleanupVerified===true,timedOut:processResult?.timedOut===true,truncated:processResult?.truncated===true};
 }
}

export async function executeVmPythonAst({
 request,toolchainManifest,kernel,initrd,workspaceRoot,reportRoot,project='python-ast-analysis',
 acceleration='tcg',signal,runner=runGuestProcess,isoRunner=runGuestProcess,
 checkCapacity=async()=>true,timeoutMs=120000,profile='ast',runtimeFixture,runtimeProject,toolchainTrust,toolchainApproval
}={}){
 if(!GUEST_PROFILES.has(profile)||process.platform!=='linux'||process.arch!=='x64'||typeof process.getuid!=='function'||process.getuid()===0||
    !toolchainManifest||toolchainManifest.schemaVersion!==1||toolchainManifest.pythonVersion!=='3.12.8'||
    !sha.test(toolchainManifest.analyzerSha256??'')||!sha.test(toolchainManifest.grammarSha256??'')||
    !sha.test(toolchainManifest.runtimeSha256??'')||!sha.test(toolchainManifest.kernelSha256??'')||
    !sha.test(toolchainManifest.initrdSha256??'')||!/^python@sha256:[a-f0-9]{64}$/.test(toolchainManifest.baseImage??'')||
    (PROFILE_HASH[profile]&&!sha.test(toolchainManifest[PROFILE_HASH[profile]]??''))||
    !['tcg','kvm'].includes(acceleration)||!Number.isSafeInteger(timeoutMs)||timeoutMs<1000||timeoutMs>180000||
    typeof project!=='string'||!project.trim()||project.length>128)throw Error('Unprivileged Linux x64 Python VM and pinned toolchain required');
 const projectInput=profile==='runtime-project'?canonicalProjectRequest(request):null;
 const {source,request:validated}=projectInput??canonicalRequest(request,profile);
 if(profile==='runtime-project'){
  if(createPythonToolchainTrust(toolchainTrust)(toolchainManifest,toolchainApproval)!==true)throw Error('Python project toolchain approval required');
  runtimeProject=projectApproval(projectInput,runtimeProject);
 }
 if(profile==='runtime-fixture'){
  if(createPythonToolchainTrust(toolchainTrust)(toolchainManifest,toolchainApproval)!==true)throw Error('Python runtime toolchain approval required');
  runtimeFixture=runtimeFixtureScope(runtimeFixture,validated);
 }
 toolchainManifest=Object.freeze({...toolchainManifest});
 await privateDirectory(workspaceRoot);
 await privateDirectory(reportRoot);
 const [kernelDigest,initrdDigest]=await Promise.all([
  protectedFileDigest(kernel,32*1024*1024),protectedFileDigest(initrd,512*1024*1024)
 ]);
 if(kernelDigest!==toolchainManifest.kernelSha256||initrdDigest!==toolchainManifest.initrdSha256)throw Error('Python guest image digest mismatch');
 const inventoryDigest=projectInput?.inventoryDigest??sourceInventoryDigest(validated.revisionSha256,validated.path,validated.sourceSha256,source.length);
 const challenge=randomBytes(32).toString('hex'),id=randomUUID(),startedAt=new Date().toISOString();
 let temporary=null,payload=null,payloadSha256=null,raw=null,runnerResult={exitCode:null,error:'PYTHON_VM_NOT_STARTED',stdout:'',stderr:'',cleanupVerified:false};
 let tempCleanupVerified=false,guestMilliseconds=0;
 try{
  if(signal?.aborted||await checkCapacity()!==true)throw Error('Python VM execution paused');
  temporary=await mkdtemp(join(workspaceRoot,'python-ast-'));
  await chmod(temporary,0o700);
  const sourceRoot=join(temporary,'source');
  await mkdir(sourceRoot,{mode:projectInput?0o755:0o700});
  if(projectInput){
   await chmod(sourceRoot,0o755);
   // The enclosing temporary directory stays private on the host. Guest
   // uid 1000 needs read permission on ISO files regardless of host uid.
   for(const file of projectInput.files){
    const parts=file.path.split('/'),name=parts.pop();
    const directory=join(sourceRoot,...parts);
    await mkdir(directory,{recursive:true,mode:0o755});
    // Explicit modes, not umask-dependent: the ISO is read-only and the
    // private enclosing host directory prevents other host users accessing it.
    let ancestor=sourceRoot;
    for(const part of parts){ancestor=join(ancestor,part);await chmod(ancestor,0o755);}
    const path=join(directory,name),handle=await open(path,'wx',0o400);
    try{await handle.writeFile(file.source);await handle.sync();}finally{await handle.close();}
    await chmod(path,0o444);
    const info=await lstat(path);
    if(!info.isFile()||(info.mode&0o222)!==0||hash(await readFile(path))!==file.sha256)throw Error('Python project source staging mismatch');
   }
  }else{
   const sourcePath=join(sourceRoot,'payload.bin');
   const sourceHandle=await open(sourcePath,'wx',0o400);
   try{await sourceHandle.writeFile(source);await sourceHandle.sync();}finally{await sourceHandle.close();}
   const sourceInfo=await lstat(sourcePath);
   if(!sourceInfo.isFile()||(sourceInfo.mode&0o222)!==0||hash(await readFile(sourcePath))!==validated.sourceSha256)throw Error('Python VM source staging mismatch');
  }
  const entry={path:validated.path,sha256:validated.sourceSha256,bytes:source.length};
  const manifest={
   version:projectInput?3:2,revisionSha256:validated.revisionSha256,inventoryDigest,
   ...(projectInput?{testModule:validated.testModule}:{}),
   ...(validated.schemaVersion===2?{workerSchemaVersion:2}:{}),
   entries:projectInput?projectInput.entries:[entry],
   toolchain:{pythonVersion:toolchainManifest.pythonVersion,analyzerSha256:toolchainManifest.analyzerSha256,
    grammarSha256:toolchainManifest.grammarSha256,runtimeSha256:toolchainManifest.runtimeSha256,
    ...(PROFILE_HASH[profile]?{[PROFILE_HASH[profile]]:toolchainManifest[PROFILE_HASH[profile]]}:{})}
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
  const args=pythonGuestArguments({kernel,initrd,payload,challenge,revisionSha256:validated.revisionSha256,acceleration,profile});
  const vmStarted=performance.now();
  raw=await runner('/usr/bin/qemu-system-x86_64',args,{timeoutMs,outputLimit:1024*1024,signal});
  guestMilliseconds=Math.max(1,Math.ceil(performance.now()-vmStarted));
  const guestContext={challenge,schemaVersion:validated.schemaVersion,revisionSha256:validated.revisionSha256,
   sourcePath:validated.path,sourceSha256:validated.sourceSha256,sourceBytes:source.length,toolchainManifest,runtimeFixture,runtimeProject};
  const parseGuest=profile==='runtime-project'?parsePythonProjectGuestResult:profile==='runtime-fixture'?parsePythonRuntimeGuestResult
   :profile==='bounded-flow'?parsePythonFlowGuestResult
   :profile==='exception-flow'?parsePythonExceptionGuestResult
   :profile==='same-scope'?parsePythonScopeGuestResult
   :profile==='lexical-scopes'?parsePythonLexicalGuestResult
   :profile==='straight-line'?parsePythonStraightGuestResult
   :parsePythonGuestResult;
  runnerResult=parseGuest(raw,guestContext);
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
 const workerPath=PROFILE_WORKER[profile];
 const profileName=profile==='runtime-project'?'python-runtime-project':profile==='runtime-fixture'?'python-runtime-fixture':profile==='exception-flow'?'python-exception-syntax':profile==='same-scope'?'python-same-scope':profile==='lexical-scopes'?'python-lexical-scopes':profile==='straight-line'?'python-straight-line':profile==='bounded-flow'?'python-bounded-flow':'python-ast-parse';
 const checkId=profile==='ast'?'python-ast-worker':profile==='bounded-flow'?'python-bounded-flow-worker':profileName;
 const checkName=profile==='ast'?'CPython 3.12.8 isolated parser process':profile==='bounded-flow'?'CPython 3.12.8 isolated bounded-flow process':'CPython 3.12.8 isolated '+profileName+' process';
 const observation=makeObservation({
  checkId,
  command:PYTHON_COMMAND+' -I -S -B '+workerPath,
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
  schemaVersion:1,id,project,profile:profileName,sourceRevision:validated.revisionSha256,
  sourcePath:validated.path,sourceSha256:validated.sourceSha256,sourceInventorySha256:inventoryDigest,
  startedAt,finishedAt,status:observation.status,parseStatus:profile==='ast'?parsedOutput?.parseStatus??null:null,
  ...(profile==='runtime-project'?{projectStatus:runnerResult.projectStatus??null,testSummary:runnerResult.testSummary??null,projectApprovalSha256:runnerResult.projectApprovalSha256??null,testModule:validated.testModule}:{}),
  ...(profile==='runtime-fixture'?{behaviorStatus:runnerResult.behaviorStatus??null,guestExitCode:runnerResult.guestExitCode??null,oracleSha256:runnerResult.oracleSha256??null}:{}),
  ...(profile==='bounded-flow'?{flowStatus:runnerResult.flowStatus??null}:{}),
  ...(profile==='exception-flow'?{exceptionStatus:runnerResult.flowStatus??null}:{}),
  ...(profile==='same-scope'?{scopeStatus:runnerResult.flowStatus??null}:{}),
  ...(profile==='lexical-scopes'?{lexicalStatus:runnerResult.flowStatus??null}:{}),
  ...(profile==='straight-line'?{straightStatus:runnerResult.flowStatus??null}:{}),
  checks:[{name:checkName,status:observation.status,exitCode:observation.exitCode}],
  scope:profile==='runtime-project'?'One approved immutable bounded Python project and declared unittest module, exact count and observed outcomes; not semantic correctness proof or production qualification':profile==='runtime-fixture'?'One approved immutable single-file CPython runtime fixture compared against exact operator-defined output and exit expectations; not independent qualification or whole-system assurance':profile==='ast'
   ?'One immutable source file parsed as data in an unprivileged isolated VM; not a semantic correctness certificate'
   :'One immutable source file analyzed as data in an unprivileged isolated VM; not semantic analysis, proof, or whole-system assurance',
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
 return {...runnerResult,reportId:id,parseStatus:profile==='ast'?parsedOutput?.parseStatus??null:null,flowStatus:runnerResult.flowStatus??null};
}

function createPinnedPythonGuestExecutor(options,workerPath,profile,project){
 if((options.workerPath??workerPath)!==workerPath)throw Error('Python worker path is pinned by the guest image');
 const {toolchainManifest,toolchainTrust,toolchainApproval}=options;
 const pinnedToolchain=toolchainManifest?Object.freeze({...toolchainManifest}):null;
 const authorize=toolchainTrust===undefined?null:createPythonToolchainTrust(toolchainTrust);
 const approval=toolchainApproval===undefined?null:structuredClone(toolchainApproval);
 if((authorize!==null||approval!==null)&&authorize?.(pinnedToolchain,approval)!==true)
  throw Error('Python VM toolchain approval required');
 return async function execute(optionsFromAdapter={}){
  if(authorize&&authorize(pinnedToolchain,approval)!==true)
   return {exitCode:null,error:'PYTHON_TOOLCHAIN_APPROVAL_INVALID',stdout:'',stderr:'',cleanupVerified:false};
  if(optionsFromAdapter.command!==PYTHON_COMMAND||
     JSON.stringify(optionsFromAdapter.args)!==JSON.stringify(['-I','-S','-B',workerPath])||
     !Buffer.isBuffer(optionsFromAdapter.input)||optionsFromAdapter.network!=='none'||
     optionsFromAdapter.memoryMiB!==256||optionsFromAdapter.cpuSeconds!==10||
     optionsFromAdapter.readOnlySource!==true||optionsFromAdapter.noSecrets!==true||
     optionsFromAdapter.timeoutMs!==15000||optionsFromAdapter.outputLimit!==MAX_WORKER_OUTPUT){
   return {exitCode:null,error:'PYTHON_VM_EXECUTION_POLICY_MISMATCH',stdout:'',stderr:'',cleanupVerified:false};
  }
  return executeVmPythonAst({...options,profile,project:options.project??project,request:optionsFromAdapter.input,signal:optionsFromAdapter.signal,toolchainManifest:pinnedToolchain});
 };
}

export function createPythonVmExecutor(options={}){
 return createPinnedPythonGuestExecutor(options,WORKER_GUEST_PATH,'ast','python-ast-analysis');
}

export function createPythonBoundedFlowVmExecutor(options={}){
 return createPinnedPythonGuestExecutor(options,FLOW_WORKER_GUEST_PATH,'bounded-flow','testlab-python-flow');
}

export function createPythonExceptionVmExecutor(options={}){
 return createPinnedPythonGuestExecutor(options,EXCEPTION_WORKER_GUEST_PATH,'exception-flow','testlab-python-exception');
}

export function createPythonScopeVmExecutor(options={}){
 return createPinnedPythonGuestExecutor(options,SCOPE_WORKER_GUEST_PATH,'same-scope','testlab-python-scope');
}

export function createPythonLexicalVmExecutor(options={}){
 return createPinnedPythonGuestExecutor(options,LEXICAL_WORKER_GUEST_PATH,'lexical-scopes','testlab-python-lexical');
}

export function createPythonStraightVmExecutor(options={}){
 return createPinnedPythonGuestExecutor(options,STRAIGHT_WORKER_GUEST_PATH,'straight-line','testlab-python-straight');
}

// A trusted operator must explicitly enroll a source-bound fixture and a signed
// toolchain. No public submission interface or arbitrary command is provided.
export function createPythonRuntimeFixtureExecutor(options={}){
 const {toolchainManifest,toolchainTrust,toolchainApproval,runtimeFixture}=options;
 const manifest=Object.freeze({...toolchainManifest});
 const approval=structuredClone(toolchainApproval);
 const authorize=createPythonToolchainTrust(toolchainTrust);
 if(authorize(manifest,approval)!==true)throw Error('Python runtime toolchain approval required');
 const fixture=runtimeFixtureScope(runtimeFixture,runtimeFixture??{});
 return async ({request,signal}={})=>{
  if(authorize(manifest,approval)!==true)throw Error('Python runtime toolchain approval invalid');
  return executeVmPythonAst({...options,request,signal,toolchainManifest:manifest,toolchainApproval:approval,profile:'runtime-fixture',runtimeFixture:fixture});
 };
}

// Trusted operator only: the project approval binds the exact inventory and
// expected test count, and the existing signed guest approval must be valid.
export function createPythonProjectFixtureExecutor(options={}){
 const {toolchainManifest,toolchainTrust,toolchainApproval,runtimeProject}=options;
 const manifest=Object.freeze({...toolchainManifest}),approval=structuredClone(toolchainApproval);
 const authorize=createPythonToolchainTrust(toolchainTrust);
 if(authorize(manifest,approval)!==true)throw Error('Python project toolchain approval required');
 if(!runtimeProject||!sha.test(runtimeProject.revisionSha256??'')||!sha.test(runtimeProject.inventoryDigest??'')||!PROJECT_MODULE.test(runtimeProject.testModule??'')||!Number.isSafeInteger(runtimeProject.expectedTests)||runtimeProject.expectedTests<1||runtimeProject.expectedTests>1000)throw Error('Approved Python project fixture required');
 const pinned=Object.freeze({revisionSha256:runtimeProject.revisionSha256,testModule:runtimeProject.testModule,inventoryDigest:runtimeProject.inventoryDigest,expectedTests:runtimeProject.expectedTests});
 return async({request,signal}={})=>{
  if(authorize(manifest,approval)!==true)throw Error('Python project toolchain approval invalid');
  return executeVmPythonAst({...options,request,signal,toolchainManifest:manifest,toolchainApproval:approval,profile:'runtime-project',runtimeProject:pinned});
 };
}
