import {createHash,createPublicKey,sign,verify} from 'node:crypto';
import {verifyReportChecksum} from './evidence.js';
import {registerPythonProjectFixture,canonicalPythonProjectTestSummary} from './vm-python-ast-runner.js';
import {normalizeProjectExecutionScope} from './project-execution-scope.js';
import {maximumGuestMilliseconds} from './execution-credits.js';

const sha=/^[a-f0-9]{64}$/;
const id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const uuid=/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const hash=value=>createHash('sha256').update(value).digest('hex');
const digest=value=>hash(JSON.stringify(value));
const matches=(value,pattern)=>typeof value==='string'&&pattern.test(value);
const keyId=key=>hash(key.export({type:'spki',format:'der'}));
const publicKey=key=>key?.type==='public'&&key.asymmetricKeyType==='ed25519';
function bytes(value,maximum){
  if(typeof value!=='string'||value.length>Math.ceil(maximum/3)*4)throw Error('Runtime fixture output budget');
  const result=Buffer.from(value,'base64');
  if(result.length>maximum||result.toString('base64')!==value)throw Error('Invalid runtime fixture bytes');
  return result;
}
function registration({profileId,testId,environmentId,source,runtimeFixture,projectRequest,runtimeProject,toolchainManifest,scope:requestedScope}={}){
  const projectScope=normalizeProjectExecutionScope(requestedScope);
  const f=runtimeFixture??{},m=toolchainManifest??{};
  if(![profileId,testId].every(value=>matches(value,id))||environmentId!=='qemu-python-ast-v1'||m.schemaVersion!==1||m.pythonVersion!=='3.12.8'||
      !matches(m.baseImage,/^python@sha256:[a-f0-9]{64}$/)||!['analyzerSha256','grammarSha256','runtimeSha256','kernelSha256','initrdSha256'].every(field=>matches(m[field],sha)))throw Error('Registered Python runtime fixture required');
  const pins=Object.freeze({pythonVersion:m.pythonVersion,baseImage:m.baseImage,analyzerSha256:m.analyzerSha256,grammarSha256:m.grammarSha256,runtimeSha256:m.runtimeSha256,kernelSha256:m.kernelSha256,initrdSha256:m.initrdSha256});
  if(projectRequest!==undefined||runtimeProject!==undefined){
    if(source!==undefined||runtimeFixture!==undefined||!Buffer.isBuffer(projectRequest))throw Error('Registered Python project fixture required');
    const fixture=registerPythonProjectFixture(projectRequest,{expectedTests:runtimeProject?.expectedTests});
    if(fixture.revisionSha256!==runtimeProject?.revisionSha256||fixture.inventoryDigest!==runtimeProject?.inventoryDigest||fixture.testModule!==runtimeProject?.testModule)throw Error('Registered Python project inventory mismatch');
    const oracleSha256=digest(fixture),definitionSha256=digest({version:projectScope?3:2,profileId,testId,environmentId,revisionSha256:fixture.revisionSha256,inventoryDigest:fixture.inventoryDigest,oracleSha256,pins,...(projectScope?{projectScope,maximumGuestMilliseconds}: {})});
    return {profileId,testId,environmentId,fixture,pins,oracleSha256,definitionSha256,request:Buffer.from(projectRequest),inventorySha256:fixture.inventoryDigest,project:true,projectScope};
  }
  if(projectScope)throw Error('Project scope requires an approved Python project fixture');
  if(!(source instanceof Uint8Array)||source.byteLength>8*1024*1024||!matches(f.revisionSha256,sha)||!matches(f.sourceSha256,sha)||hash(Buffer.from(source))!==f.sourceSha256||
      typeof f.path!=='string'||f.path.length>4096||!f.path.isWellFormed()||/[\\\x00-\x1f\x7f]/.test(f.path)||f.path.split('/').some(part=>!part||part==='.'||part==='..')||
      !Number.isInteger(f.expectedExitCode)||f.expectedExitCode<0||f.expectedExitCode>255)throw Error('Registered Python runtime fixture required');
  bytes(f.expectedStdoutBase64,384*1024);bytes(f.expectedStderrBase64,16*1024);
  const fixture=Object.freeze({revisionSha256:f.revisionSha256,path:f.path,sourceSha256:f.sourceSha256,expectedExitCode:f.expectedExitCode,
    expectedStdoutBase64:f.expectedStdoutBase64,expectedStderrBase64:f.expectedStderrBase64});
  const oracleSha256=digest(fixture),definitionSha256=digest({version:1,profileId,testId,environmentId,revisionSha256:f.revisionSha256,path:f.path,sourceSha256:f.sourceSha256,oracleSha256,pins});
  const request=JSON.stringify({schemaVersion:1,path:f.path,revisionSha256:f.revisionSha256,sourceSha256:f.sourceSha256,sourceBase64:Buffer.from(source).toString('base64')});
  const inventorySha256=hash('testlab-python-source-v2\n'+f.revisionSha256+'\n'+JSON.stringify({path:f.path,sha256:f.sourceSha256,bytes:source.byteLength})+'\n');
  return {profileId,testId,environmentId,fixture,pins,oracleSha256,definitionSha256,request,inventorySha256};
}
function scope(reg,context){
  if(!matches(context?.runId,uuid)||context.profileId!==reg.profileId||context.definitionSha256!==reg.definitionSha256||context.revisionSha256!==reg.fixture.revisionSha256)throw Error('Python runtime execution scope mismatch');
  return {runId:context.runId,profileId:reg.profileId,definitionSha256:reg.definitionSha256,revisionSha256:reg.fixture.revisionSha256,testId:reg.testId,environmentId:reg.environmentId};
}
function canonicalReport(reg,result,report){
  if(!verifyReportChecksum(report)||!matches(report.id,uuid)||report.id!==result?.reportId||report.schemaVersion!==1||report.profile!==(reg.project?'python-runtime-project':'python-runtime-fixture')||
      report.sourceRevision!==reg.fixture.revisionSha256||report.sourceInventorySha256!==reg.inventorySha256||report.productionReady!==false||
      report.evidence?.error!==null||!Array.isArray(report.observations)||report.observations.length!==1)throw Error('Python runtime report scope or checksum mismatch');
  if(reg.project){
    if(report.testModule!==reg.fixture.testModule||report.projectApprovalSha256!==reg.oracleSha256||result.projectApprovalSha256!==reg.oracleSha256)throw Error('Python project report scope mismatch');
  }else if(report.sourcePath!==reg.fixture.path||report.sourceSha256!==reg.fixture.sourceSha256||report.oracleSha256!==reg.oracleSha256||result.oracleSha256!==reg.oracleSha256||
      !Number.isInteger(report.guestExitCode)||report.guestExitCode<0||report.guestExitCode>255||result.guestExitCode!==report.guestExitCode)throw Error('Python fixture report scope mismatch');
  const e=report.execution??{},o=report.observations[0],env=o.environment??{};
  if(e.engine!=='qemu-python-ast-v1'||e.network!=='disabled'||e.sourceReadOnly!==true||e.childUid!==1000||e.childGid!==1000||e.memoryMiB!==256||e.cpuSeconds!==10||e.workerTimeoutMs!==15000||e.vmCleanupVerified!==true||e.tempCleanupVerified!==true||e.cleanupVerified!==true||!Number.isSafeInteger(e.guestMilliseconds)||e.guestMilliseconds<1||
      !matches(e.payloadSha256,sha)||e.baseImage!==reg.pins.baseImage||e.kernelSha256!==reg.pins.kernelSha256||e.initrdSha256!==reg.pins.initrdSha256||
      Object.entries(reg.pins).some(([field,value])=>env[field]!==value)||env.engine!=='qemu-python-ast-v1'||env.network!=='none'||env.sourceReadOnly!==true||env.cleanupVerified!==true||env.childUid!==1000||env.childGid!==1000||env.memoryMiB!==256||env.cpuSeconds!==10||env.workerTimeoutMs!==15000||o.checkId!==(reg.project?'python-runtime-project':'python-runtime-fixture')||o.timedOut!==false||o.evidence?.executorError!==null||o.evidence.captureTruncated!==false||result.cleanupVerified!==true||result.timedOut===true||result.truncated===true)throw Error('Python runtime containment or toolchain result unconfirmed');
  if(reg.projectScope&&e.guestMilliseconds>maximumGuestMilliseconds)throw Error('Python project guest meter exceeds enrolled bound');
  const stdout=bytes(report.evidence.stdoutBase64,384*1024),stderr=bytes(report.evidence.stderrBase64,16*1024);
  if(result.stdoutBase64!==report.evidence.stdoutBase64||result.stderrBase64!==report.evidence.stderrBase64)throw Error('Python runtime output mismatch');
  if(reg.project){
    if(stderr.length)throw Error('Unexpected project runtime stderr');
    const {passed,testSummary}=canonicalPythonProjectTestSummary(JSON.parse(stdout.toString('utf8')),reg.fixture);
    const status=passed?'PASSED':'FAILED',behaviorStatus=passed?'TESTS_PASSED':'TESTS_FAILED';
    if(report.status!==status||o.status!==status||o.exitCode!==(passed?0:1)||result.exitCode!==o.exitCode||report.projectStatus!==behaviorStatus||result.projectStatus!==behaviorStatus||
       JSON.stringify(testSummary)!==JSON.stringify(report.testSummary)||JSON.stringify(testSummary)!==JSON.stringify(result.testSummary)||stdout.toString('utf8')!==JSON.stringify(testSummary)+'\n')throw Error('Python project test result inconsistency');
    return {status,behaviorStatus,guestExitCode:o.exitCode,stdoutSha256:hash(stdout),stderrSha256:hash(stderr),testSummary};
  }
  const passed=report.guestExitCode===reg.fixture.expectedExitCode&&stdout.toString('base64')===reg.fixture.expectedStdoutBase64&&stderr.toString('base64')===reg.fixture.expectedStderrBase64;
  const status=passed?'PASSED':'FAILED',behaviorStatus=passed?'MATCHED_EXPECTED_BEHAVIOR':'BEHAVIOR_MISMATCH';
  if(report.status!==status||o.status!==status||o.exitCode!==(passed?0:1)||result.exitCode!==o.exitCode||report.behaviorStatus!==behaviorStatus||result.behaviorStatus!==behaviorStatus)throw Error('Python runtime oracle inconsistency');
  return {status,behaviorStatus,guestExitCode:report.guestExitCode,stdoutSha256:hash(stdout),stderrSha256:hash(stderr)};
}
function roleBody(reg,context,role,signer,reportId,reportSha256,behavior,guestMilliseconds){
  if(!['worker','reviewer'].includes(role)||!matches(reportId,uuid)||!matches(reportSha256,sha)||!matches(signer,sha)||
      !['PASSED','FAILED'].includes(behavior?.status)||!Number.isInteger(behavior.guestExitCode)||behavior.guestExitCode<0||behavior.guestExitCode>255||!matches(behavior.stdoutSha256,sha)||!matches(behavior.stderrSha256,sha))throw Error('Invalid signed runtime evidence');
  let projectFields={};
  if(reg.project){
    const {passed,testSummary}=canonicalPythonProjectTestSummary(behavior.testSummary,reg.fixture);
    if((behavior.status==='PASSED')!==passed||behavior.behaviorStatus!==(passed?'TESTS_PASSED':'TESTS_FAILED')||behavior.guestExitCode!==(passed?0:1)||behavior.stdoutSha256!==hash(JSON.stringify(testSummary)+'\n')||behavior.stderrSha256!==hash(''))throw Error('Signed project result mismatch');
    projectFields={testSummary};
  }else{
    const expected=behavior.guestExitCode===reg.fixture.expectedExitCode&&behavior.stdoutSha256===hash(bytes(reg.fixture.expectedStdoutBase64,384*1024))&&behavior.stderrSha256===hash(bytes(reg.fixture.expectedStderrBase64,16*1024));
    if(expected!==(behavior.status==='PASSED')||behavior.behaviorStatus!==(expected?'MATCHED_EXPECTED_BEHAVIOR':'BEHAVIOR_MISMATCH'))throw Error('Signed oracle mismatch');
  }
  if(reg.projectScope&&(!Number.isSafeInteger(guestMilliseconds)||guestMilliseconds<1||guestMilliseconds>maximumGuestMilliseconds))throw Error('Invalid signed Python guest meter');
  return {version:reg.projectScope?2:1,purpose:'reviewed-python-runtime',...scope(reg,context),role,signer,oracleSha256:reg.oracleSha256,reportId,reportSha256,
    ...(reg.projectScope?{projectScope:reg.projectScope,guestMilliseconds}:{}),
    behavior:{status:behavior.status,behaviorStatus:behavior.behaviorStatus,guestExitCode:behavior.guestExitCode,stdoutSha256:behavior.stdoutSha256,stderrSha256:behavior.stderrSha256,...projectFields}};
}
// A role owns its private key and guest executor. Registered callbacks run
// independently; only hashed output and signed bounded evidence leave this role.
export function createPythonRuntimeEvidenceRole(options={}){
  const reg=registration(options),{role,privateKey,execute,readReport}=options;
  if(!['worker','reviewer'].includes(role)||privateKey?.type!=='private'||privateKey.asymmetricKeyType!=='ed25519'||typeof execute!=='function'||typeof readReport!=='function')throw Error('Python runtime evidence role required');
  const signer=keyId(createPublicKey(privateKey));
  const perform=async (context,signal)=>{
    scope(reg,context);signal?.throwIfAborted();
    const result=await execute({request:Buffer.from(reg.request),signal});
    signal?.throwIfAborted();const report=await readReport(result?.reportId);
    const behavior=canonicalReport(reg,result,report);
    signal?.throwIfAborted();const body=roleBody(reg,context,role,signer,report.id,report.integrity.digest,behavior,report.execution.guestMilliseconds);
    return {body,signature:sign(null,Buffer.from(JSON.stringify(body)),privateKey).toString('base64')};
  };
  return Object.freeze(Object.assign(perform,{profileId:reg.profileId,definitionSha256:reg.definitionSha256,revisionSha256:reg.fixture.revisionSha256,scope:reg.projectScope??null,role,validateContext:context=>scope(reg,context)}));
}
function authenticated(reg,context,envelope,role,key){
  const b=envelope?.body;
  const body=roleBody(reg,context,role,keyId(key),b?.reportId,b?.reportSha256,b?.behavior,b?.guestMilliseconds);
  if(typeof envelope.signature!=='string'||!/^[A-Za-z0-9+/]{86}==$/.test(envelope.signature)||JSON.stringify(body)!==JSON.stringify(b))throw Error('Unverified Python runtime signature');
  const signature=Buffer.from(envelope.signature,'base64');
  if(signature.toString('base64')!==envelope.signature||!verify(null,Buffer.from(JSON.stringify(body)),key,signature))throw Error('Unverified Python runtime signature');
  return body;
}
export function createReviewedPythonRuntimeProfile(options={}){
  const reg=registration(options),{workerPublicKey,reviewerPublicKey,collect,review,checkCapacity}=options;
  if(!publicKey(workerPublicKey)||!publicKey(reviewerPublicKey)||workerPublicKey.equals(reviewerPublicKey)||[collect,review,checkCapacity].some(fn=>typeof fn!=='function'))throw Error('Independent Python runtime enrollment required');
  function observe(context,worker,reviewer){
    const left=authenticated(reg,context,worker,'worker',workerPublicKey),right=authenticated(reg,context,reviewer,'reviewer',reviewerPublicKey);
    if(left.reportId===right.reportId||left.reportSha256===right.reportSha256||JSON.stringify(left.behavior)!==JSON.stringify(right.behavior))throw Error('Independent Python runtime replay disagrees');
    const report={independentReplay:'MATCHED',proof:'NOT_A_PROOF',productionReady:false,deploymentAuthorized:false,behavior:left.behavior,worker,reviewer,
      ...(reg.projectScope?{meter:{unit:'guest-millisecond',workerGuestMilliseconds:left.guestMilliseconds,reviewerGuestMilliseconds:right.guestMilliseconds,maximumGuestMilliseconds,billingAuthorized:false}}:{})};
    return {...scope(reg,context),status:left.behavior.status,report,evidenceId:digest(report)};
  }
  return Object.freeze({id:reg.profileId,definitionSha256:reg.definitionSha256,revisionSha256:reg.fixture.revisionSha256,kind:reg.project?'python-runtime-project':'python-runtime-fixture',...(reg.projectScope?{scope:reg.projectScope}:{}),async execute(context,signal){
    scope(reg,context);if(signal?.aborted||await checkCapacity()!==true)throw Error('Python runtime capacity unavailable');
    const worker=await collect(context,signal);authenticated(reg,context,worker,'worker',workerPublicKey);
    if(signal?.aborted||await checkCapacity()!==true)throw Error('Independent runtime capacity unavailable');
    const reviewer=await review(context,signal);signal?.throwIfAborted();return observe(context,worker,reviewer);
  },async recover(context,signal){
    // Lookup only. In particular, an interrupted worker or reviewer is never
    // relaunched to manufacture an apparently successful historic receipt.
    if(!reg.projectScope||typeof collect.lookup!=='function'||typeof review.lookup!=='function'||signal?.aborted)return null;
    try{scope(reg,context);const worker=await collect.lookup(context,signal);if(worker?.status!=='RECORDED'||signal?.aborted)return null;
      const reviewer=await review.lookup(context,signal);if(reviewer?.status!=='RECORDED'||signal?.aborted)return null;
      return observe(context,worker.result,reviewer.result);
    }catch{return null;}
  },async verify(observation,context){
    try{return JSON.stringify(observe(context,observation?.report?.worker,observation?.report?.reviewer))===JSON.stringify(observation);}catch{return false;}
  }});
}
