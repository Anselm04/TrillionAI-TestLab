import {validLanguageInventory} from './snapshot-language-inventory.js';
import {isDeepStrictEqual} from 'node:util';
import {parseNodeGuestResult} from './vm-node-runner.js';
import {createHash,createPublicKey,sign,verify} from 'node:crypto';
import {makeObservation,verifyReportChecksum,sealReport,readNodeTapSummary} from './evidence.js';
import {validNodeBootContext} from './node-report-context.js';
import {maximumGuestMilliseconds} from './execution-credits.js';
const sha=/^[a-f0-9]{64}$/;
const id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
export const nodeEvidenceDigest=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
export function nodeKeyId(key){
 const pub=key?.type==='public'?key:createPublicKey(key);
 if(pub.asymmetricKeyType!=='ed25519')throw Error('Ed25519 key required');
 return createHash('sha256').update(pub.export({type:'spki',format:'der'})).digest('hex');
}
export function nodeProfileDefinition(p){
 if(typeof p?.id!=='string'||!id.test(p.id)||typeof p.project!=='string'||!id.test(p.project)||![p.revisionSha256,p.kernelSha256,p.initrdSha256].every(x=>typeof x==='string'&&sha.test(x))||!['tcg','kvm'].includes(p.acceleration??'tcg')||!Number.isInteger(p.testTimeoutMs??30000)||(p.testTimeoutMs??30000)<100||(p.testTimeoutMs??30000)>120000)throw Error('Invalid registered VM profile');
 return nodeEvidenceDigest({version:1,profileId:p.id,project:p.project,revisionSha256:p.revisionSha256,kernelSha256:p.kernelSha256,initrdSha256:p.initrdSha256,acceleration:p.acceleration??'tcg',testTimeoutMs:p.testTimeoutMs??30000,command:'node --test --test-reporter=tap',network:'none',memoryMiB:1024,cpus:1,childUid:1000});
}
function context(c,p){
 if(typeof c?.runId!=='string'||!id.test(c.runId)||c.profileId!==p.id||c.revisionSha256!==p.revisionSha256||c.definitionSha256!==nodeProfileDefinition(p))throw Error('Execution context mismatch');
 return {runId:c.runId,profileId:c.profileId,definitionSha256:c.definitionSha256,revisionSha256:c.revisionSha256};
}
// The original runner checks a fresh boot challenge. Here the signed serial
// record lets us recheck consistency, not independently attest the hypervisor.
function guestRecord(report) {
 const {serialStdout,serialStderr,stdoutBase64,stderrBase64,output,error,verificationFailure}=report.evidence;
 if(typeof serialStderr!=='string'||serialStderr.length>8192||Object.keys(report.evidence).length!==7)return null;
 if(typeof serialStdout!=='string'||serialStdout.length>131072||error!==null||verificationFailure!==null)return null;
 const encoded=/^TESTLAB_VM_RESULT:([^\r\n]+)$/m.exec(serialStdout)?.[1];
 if(!encoded||encoded.length>120000)return null;
 const {challenge}=JSON.parse(Buffer.from(encoded,'base64').toString('utf8'));
 if(typeof challenge!=='string'||!sha.test(challenge))return null;
 const parsed=parseNodeGuestResult({stdout:serialStdout,cleanupVerified:report.execution.cleanupVerified,exitCode:0},
  {challenge,revisionSha256:report.sourceRevision.sha});
 if(parsed.error!==null||parsed.outputTruncated!==false||parsed.timedOut!==false||
    parsed.stdoutBase64!==stdoutBase64||parsed.stderrBase64!==stderrBase64||
    parsed.output!==output||typeof parsed.nodeVersion!=='string')return null;
 return {challenge,parsed};
}

// Node 22 emits a depth-first stream with numbered sibling results, nested
// plans and a diagnostic block for each test or suite. Parse stdout only.
// Exclude timing, logs and stack traces from comparison across two boots.
const duration = value => /^\d+(?:\.\d+)?$/.test(value)&&Number.isFinite(Number(value));
function caseRecord(report) {
 const observation=report.observations[0];
 const {nodeSuite,nodeCases}=observation.evidence;
 const stdout=Buffer.from(report.evidence.stdoutBase64,'base64').toString('utf8');
 const counts=readNodeTapSummary(stdout);
 if(nodeSuite!==true||counts.state!=='parsed'||counts.tests===0||
    JSON.stringify(counts)!==JSON.stringify(nodeCases)||counts.cancelled||
    (observation.status==='PASSED'&&(counts.skipped||counts.todo)))return null;
 const lines=stdout.split(/\r?\n/);
 if(lines[0]!=='TAP version 13')return null;
 const frame=()=>({seen:0,name:null,failed:false});
 const stack=[frame()],results=[];
 const totals={tests:0,suites:0,pass:0,fail:0,cancelled:0,skipped:0,todo:0};
 for(let i=1;i<lines.length;i++){
  const line=lines[i];
  const [,spaces,content]=/^( *)(.*)$/s.exec(line);
  if(!content)continue;
  if(spaces.length%4!==0||spaces.length>256)return null;
  const depth=spaces.length/4;
  const parent=stack[depth-1];
  if(content.startsWith('# Subtest: ')){
   if(depth===stack.length&&parent?.name&&!parent.planned)stack.push(frame());
   if(depth!==stack.length-1||stack[depth].name!==null)return null;
   stack[depth].name=content.slice('# Subtest: '.length);
   continue;
  }
  if(content.startsWith('#'))continue;
  const current=stack.at(-1);
  if(depth!==stack.length-1)return null;
  if(content.startsWith('1..')){
   if(current.name!==null||!current.seen||content!=='1..'+current.seen)return null;
   if(depth===0){
    for(const key of Object.keys(totals)){
     if(counts[key]!==totals[key]||lines[++i]!=='# '+key+' '+totals[key])return null;
    }
    const footer=lines[++i];
    if(!footer?.startsWith('# duration_ms ')||!duration(footer.slice('# duration_ms '.length))||lines.slice(i+1).some(Boolean))return null;
    return JSON.stringify({counts,results,nodeVersion:observation.environment.nodeVersion});
   }
   parent.planned=true;
   parent.childFailure=current.failed;
   stack.pop();
   continue;
  }
  // A literal '#' in a test name is escaped by Node's reporter. Do not
  // let a directive be hidden inside both the title and the result.
  if(!current.name||/(?:^|[^\\])#/.test(current.name))return null;
  const failed=content.startsWith('not ok ');
  const prefix=(failed?'not ok ':'ok ')+(current.seen+1)+' - '+current.name;
  if(!content.startsWith(prefix)||(!failed&&current.childFailure))return null;
  const suffix=content.slice(prefix.length);
  if(suffix&&!/^ # (?:SKIP|TODO)(?: .*)?$/.test(suffix))return null;
  if(observation.status==='PASSED'&&(failed||suffix))return null;
  const indent=spaces+'  ';
  if(lines[++i]!==indent+'---')return null;
  let type,timing;
  while(++i<lines.length&&lines[i]!==indent+'...'){
   if(!lines[i].startsWith(indent)&&lines[i]!=='')return null;
   const field=lines[i].slice(indent.length);
   if(field.startsWith('type: ')){
    if(type||!/^type: '(test|suite)'$/.test(field))return null;
    type=field.slice(7,-1);
   }else if(field.startsWith('duration_ms: ')){
    if(timing||!duration(field.slice('duration_ms: '.length)))return null;
    timing=true;
   }else if(!failed){
    // The pinned TAP reporter emits just timing and type for a pass.
    // Failure details must never survive a changed result and footer.
    return null;
   }
  }
  if(!type||!timing||i>=lines.length)return null;
  if(type==='suite')totals.suites++;
  else{
   totals.tests++;
   if(suffix.startsWith(' # TODO'))totals.todo++;
   else if(suffix.startsWith(' # SKIP'))totals.skipped++;
   else if(failed)totals.fail++;
   else totals.pass++;
  }
  if(failed&&!suffix)current.failed=true;
  results.push([type,line]);
  current.name=null;
  current.planned=false;
  current.childFailure=false;
  current.seen++;
 }
 return null;
}
function matchingReports(a,b){
 const left=a.observations[0],right=b.observations[0];
 return isDeepStrictEqual(a.sourceRevision,b.sourceRevision)&&isDeepStrictEqual(a.languageInventory,b.languageInventory)&&
  a.status===b.status&&left.exitCode===right.exitCode&&guestRecord(a).challenge!==guestRecord(b).challenge&&caseRecord(a)===caseRecord(b);
}

const commonFields=['id','project','sourceRevision','status','observations','evidence','execution','snapshotCleanupVerified',
 'productionReady','integrity','languageInventory','deploymentAuthorized','certified','guaranteed'];
const vmFields=[...commonFields,'schemaVersion','profile','checks','scope','startedAt','finishedAt','executionContext'];
const vmScope='Observed named command inside a pinned VM; not a product certificate or universal isolation guarantee.';
const isoTime=value=>typeof value==='string'&&value.length===24&&new Date(value).toISOString()===value;
function metadataValid(r,bound){
 const source=r.sourceRevision;
 const versioned=Object.hasOwn(r,'schemaVersion');
 const allowed=versioned?vmFields:commonFields;
 if(Object.keys(r).some(key=>!allowed.includes(key)))return false;
 for(const field of ['deploymentAuthorized','certified','guaranteed']){
  if(Object.hasOwn(r,field)&&r[field]!==false)return false;
 }
 const ms=r.execution.guestMilliseconds;
 if((versioned||Object.hasOwn(r.execution,'guestMilliseconds'))&&
    (!Number.isSafeInteger(ms)||ms<1||ms>maximumGuestMilliseconds))return false;
 if((versioned||Object.hasOwn(source,'fileCount'))&&
    (!Number.isSafeInteger(source.fileCount)||source.fileCount<1||source.fileCount>100000))return false;
 // Historical direct callers supplied the digest and case evidence without
 // the VM envelope. Boot-bound evidence always needs the complete envelope.
 if(!versioned)return !bound&&Object.keys(source).every(key=>key==='sha'||key==='fileCount');
 if(r.schemaVersion!==1||r.profile!=='node-built-in-tests'||r.scope!==vmScope||
    source.status!=='SNAPSHOT_VERIFIED'||source.algorithm!=='sha256'||source.manifestVersion!==1||
    !Number.isSafeInteger(source.bytes)||source.bytes<0||source.bytes>256*1024*1024||Object.keys(source).length!==6)return false;
 // The monotonic guest counter is rounded up, wall-clock timestamps down.
 if(!isoTime(r.startedAt)||!isoTime(r.finishedAt)||Date.parse(r.finishedAt)-Date.parse(r.startedAt)+1<ms)return false;
 return isDeepStrictEqual(r.checks,[{name:'VM Node.js built-in test suite',status:r.status,exitCode:r.observations[0].exitCode}]);
}
function reportValid(r,p,expected,requireExecutionContext){
 try{
  if(!r||!verifyReportChecksum(r)||typeof r.id!=='string'||!id.test(r.id)||r.project!==p.project||
     r.sourceRevision?.sha!==p.revisionSha256||r.snapshotCleanupVerified!==true||r.productionReady!==false||
     !['PASSED','FAILED'].includes(r.status)||r.observations?.length!==1)return false;
  const bound=Object.hasOwn(r,'executionContext')||Object.hasOwn(r.execution,'contextNonce');
  if(typeof requireExecutionContext!=='boolean'||(requireExecutionContext&&!bound)||!metadataValid(r,bound))return false;
  if((bound||Object.hasOwn(r,'languageInventory'))&&!validLanguageInventory(r.languageInventory,r.sourceRevision))return false;
  const {integrity,...body}=r;sealReport(body);
  const guest=guestRecord(r);
  if(!guest||(bound&&!validNodeBootContext(r,expected,guest.challenge)))return false;
  const {guestMilliseconds,contextNonce,...policy}=r.execution;
  const machine={engine:'qemu-node-v1',kernelSha256:p.kernelSha256,initrdSha256:p.initrdSha256};
  if(!isDeepStrictEqual(policy,{...machine,cleanupVerified:true,network:'disabled',readOnly:true,resourceLimits:true}))return false;
  // Derive the full observation again from the guest frame. Missing controls
  // or a contradictory reason, status or environment cannot be signed.
  const observation=makeObservation({
   checkId:'node-built-in-tests',command:'node --test --test-reporter=tap',
   runnerResult:{...guest.parsed,nodeSuite:true,nodeCases:readNodeTapSummary(guest.parsed.output)},
   environment:{...machine,acceleration:p.acceleration??'tcg',network:'none',sourceReadOnly:true,
    childUid:1000,memoryMiB:1024,cpus:1,nodeVersion:guest.parsed.nodeVersion}
  });
  return isDeepStrictEqual(r.observations,[observation])&&caseRecord(r)!==null;
 }catch{return false;}
}
function independentValid(report,independent,profile,expected,requireExecutionContext){
 return reportValid(independent,profile,expected,requireExecutionContext)&&independent.id!==report.id&&
  Object.hasOwn(report,'executionContext')===Object.hasOwn(independent,'executionContext');
}
const signed=(body,key)=>({body,signature:sign(null,Buffer.from(JSON.stringify(body)),key).toString('base64')});
function signatureValid(envelope,key){
 try{
  if(typeof envelope.signature!=='string'||envelope.signature.length!==88)return false;
  const bytes=Buffer.from(envelope.signature,'base64');
  return bytes.length===64&&bytes.toString('base64')===envelope.signature&&verify(null,Buffer.from(JSON.stringify(envelope.body)),key,bytes);
 }catch{return false;}
}
export function attestNodeReport({report,expected,profile,workerPrivateKey,requireExecutionContext=false}){
 if(!reportValid(report,profile,expected,requireExecutionContext))throw Error('VM evidence not eligible');
 return signed({version:1,...context(expected,profile),reportId:report.id,reportSha256:nodeEvidenceDigest(report),status:report.status,workerKeyId:nodeKeyId(workerPrivateKey)},workerPrivateKey);
}
export function verifyNodeAttestation({attestation,report,expected,profile,workerPublicKey,requireExecutionContext=false}){
 try{
  const body={version:1,...context(expected,profile),reportId:report.id,reportSha256:nodeEvidenceDigest(report),status:report.status,workerKeyId:nodeKeyId(workerPublicKey)};
  return reportValid(report,profile,expected,requireExecutionContext)&&JSON.stringify(body)===JSON.stringify(attestation.body)&&signatureValid(attestation,workerPublicKey);
 }catch{return false;}
}
export async function reviewNodeReport({attestation,report,expected,profile,workerPublicKey,reviewerPrivateKey,rerun,signal,requireExecutionContext=false}){
 if(typeof rerun!=='function'||!verifyNodeAttestation({attestation,report,expected,profile,workerPublicKey,requireExecutionContext})||nodeKeyId(workerPublicKey)===nodeKeyId(reviewerPrivateKey)||signal?.aborted)throw Error('Independent review refused');
 // The reviewer executes its own pinned source snapshot and guest. It never
 // treats the worker signature or checksum alone as independent verification.
 const independent=await rerun(structuredClone(context(expected,profile)),signal);
 if(signal?.aborted||!independentValid(report,independent,profile,expected,requireExecutionContext))throw Error('Independent execution unavailable');
 const matched=matchingReports(report,independent);
 const review=signed({version:1,...context(expected,profile),attestationSha256:nodeEvidenceDigest(attestation),independentReportId:independent.id,independentReportSha256:nodeEvidenceDigest(independent),reviewerKeyId:nodeKeyId(reviewerPrivateKey),decision:matched?'EVIDENCE_ACCEPTED':'BLOCKED',status:matched?report.status:'INCONSISTENT',productionReady:false,deploymentAuthorized:false},reviewerPrivateKey);
 return {review,independent};
}
export function verifyNodeReview({review,independent,attestation,report,expected,profile,workerPublicKey,reviewerPublicKey,requireExecutionContext=false}){
 try{
  if(!verifyNodeAttestation({attestation,report,expected,profile,workerPublicKey,requireExecutionContext})||!independentValid(report,independent,profile,expected,requireExecutionContext))return false;
  const matched=matchingReports(report,independent);
  const body={version:1,...context(expected,profile),attestationSha256:nodeEvidenceDigest(attestation),independentReportId:independent.id,independentReportSha256:nodeEvidenceDigest(independent),reviewerKeyId:nodeKeyId(reviewerPublicKey),decision:matched?'EVIDENCE_ACCEPTED':'BLOCKED',status:matched?report.status:'INCONSISTENT',productionReady:false,deploymentAuthorized:false};
  return body.reviewerKeyId!==attestation.body.workerKeyId&&JSON.stringify(body)===JSON.stringify(review.body)&&signatureValid(review,reviewerPublicKey);
 }catch{return false;}
}
