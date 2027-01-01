import {createHash,createPublicKey,sign,verify} from 'node:crypto';
import {verifyReportChecksum,sealReport,readNodeTapSummary} from './evidence.js';
const sha=/^[a-f0-9]{64}$/;
const id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
export const nodeEvidenceDigest=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
export function nodeKeyId(key){
 const pub=key?.type==='public'?key:createPublicKey(key);
 if(pub.asymmetricKeyType!=='ed25519')throw Error('Ed25519 key required');
 return createHash('sha256').update(pub.export({type:'spki',format:'der'})).digest('hex');
}
export function nodeProfileDefinition(p){
 if(!id.test(p?.id??'')||!id.test(p.project??'')||![p.revisionSha256,p.kernelSha256,p.initrdSha256].every(x=>typeof x==='string'&&sha.test(x))||!['tcg','kvm'].includes(p.acceleration??'tcg')||!Number.isInteger(p.testTimeoutMs??30000)||(p.testTimeoutMs??30000)<100||(p.testTimeoutMs??30000)>120000)throw Error('Invalid registered VM profile');
 return nodeEvidenceDigest({version:1,profileId:p.id,project:p.project,revisionSha256:p.revisionSha256,kernelSha256:p.kernelSha256,initrdSha256:p.initrdSha256,acceleration:p.acceleration??'tcg',testTimeoutMs:p.testTimeoutMs??30000,command:'node --test --test-reporter=tap',network:'none',memoryMiB:1024,cpus:1,childUid:1000});
}
function context(c,p){
 if(!id.test(c?.runId??'')||c.profileId!==p.id||c.revisionSha256!==p.revisionSha256||c.definitionSha256!==nodeProfileDefinition(p))throw Error('Execution context mismatch');
 return {runId:c.runId,profileId:c.profileId,definitionSha256:c.definitionSha256,revisionSha256:c.revisionSha256};
}
// Compare the bounded TAP record, excluding timing and diagnostic noise.
// Legacy exit-only reports remain readable but cannot authorize VM review.
function caseRecord(observation) {
 const {nodeSuite,nodeCases,stdoutStderr}=observation.evidence;
 const counts=readNodeTapSummary(stdoutStderr);
 if(nodeSuite!==true||counts.state!=='parsed'||counts.tests===0||
    JSON.stringify(counts)!==JSON.stringify(nodeCases)||counts.cancelled||
    (observation.status==='PASSED'&&(counts.skipped||counts.todo)))return null;
 const lines=stdoutStderr.split(/\r?\n/);
 const results=lines.filter(line=>/^ *(?:not )?ok \d+ - .+/.test(line));
 const plans=lines.filter(line=>/^1\.\.\d+$/.test(line));
 if(plans.length!==1||Number(plans[0].slice(3))!==results.filter(line=>!line.startsWith(' ')).length||
    results.length!==counts.tests+counts.suites||
    (counts.fail===0&&results.some(line=>/^ *not ok /.test(line)))||
    results.filter(line=>/^ *not ok /.test(line)).length<counts.fail)return null;
 return JSON.stringify({counts,results,nodeVersion:observation.environment.nodeVersion});
}
function matchingReports(a,b){
 const left=a.observations[0],right=b.observations[0];
 return a.status===b.status&&left.exitCode===right.exitCode&&caseRecord(left)===caseRecord(right);
}
function reportValid(r,p){
 try{
  if(!r||!verifyReportChecksum(r)||!id.test(r.id??'')||r.project!==p.project||r.sourceRevision?.sha!==p.revisionSha256||r.snapshotCleanupVerified!==true||r.productionReady!==false||!['PASSED','FAILED'].includes(r.status)||r.observations?.length!==1)return false;
  const {integrity,...body}=r;sealReport(body);
  const e=r.execution,o=r.observations[0],v=o.environment;
  return caseRecord(o)!==null&&e?.engine==='qemu-node-v1'&&e.kernelSha256===p.kernelSha256&&e.initrdSha256===p.initrdSha256&&e.cleanupVerified===true&&e.network==='disabled'&&e.readOnly===true&&e.resourceLimits===true&&o.checkId==='node-built-in-tests'&&o.command==='node --test --test-reporter=tap'&&o.status===r.status&&!o.timedOut&&o.evidence?.captureTruncated===false&&o.evidence.executorError===null&&v?.engine==='qemu-node-v1'&&v.kernelSha256===p.kernelSha256&&v.initrdSha256===p.initrdSha256&&v.acceleration===(p.acceleration??'tcg')&&v.network==='none'&&v.sourceReadOnly===true&&v.childUid===1000&&v.memoryMiB===1024&&v.cpus===1&&/^v22\.\d+\.\d+$/.test(v.nodeVersion??'');
 }catch{return false;}
}
const signed=(body,key)=>({body,signature:sign(null,Buffer.from(JSON.stringify(body)),key).toString('base64')});
function signatureValid(envelope,key){
 try{
  if(typeof envelope.signature!=='string'||envelope.signature.length!==88)return false;
  const bytes=Buffer.from(envelope.signature,'base64');
  return bytes.length===64&&bytes.toString('base64')===envelope.signature&&verify(null,Buffer.from(JSON.stringify(envelope.body)),key,bytes);
 }catch{return false;}
}
export function attestNodeReport({report,expected,profile,workerPrivateKey}){
 if(!reportValid(report,profile))throw Error('VM evidence not eligible');
 return signed({version:1,...context(expected,profile),reportId:report.id,reportSha256:nodeEvidenceDigest(report),status:report.status,workerKeyId:nodeKeyId(workerPrivateKey)},workerPrivateKey);
}
export function verifyNodeAttestation({attestation,report,expected,profile,workerPublicKey}){
 try{
  const body={version:1,...context(expected,profile),reportId:report.id,reportSha256:nodeEvidenceDigest(report),status:report.status,workerKeyId:nodeKeyId(workerPublicKey)};
  return reportValid(report,profile)&&JSON.stringify(body)===JSON.stringify(attestation.body)&&signatureValid(attestation,workerPublicKey);
 }catch{return false;}
}
export async function reviewNodeReport({attestation,report,expected,profile,workerPublicKey,reviewerPrivateKey,rerun,signal}){
 if(typeof rerun!=='function'||!verifyNodeAttestation({attestation,report,expected,profile,workerPublicKey})||nodeKeyId(workerPublicKey)===nodeKeyId(reviewerPrivateKey)||signal?.aborted)throw Error('Independent review refused');
 // The reviewer executes its own pinned source snapshot and guest. It never
 // treats the worker signature or checksum alone as independent verification.
 const independent=await rerun(structuredClone(context(expected,profile)),signal);
 if(signal?.aborted||!reportValid(independent,profile)||independent.id===report.id)throw Error('Independent execution unavailable');
 const matched=matchingReports(report,independent);
 const review=signed({version:1,...context(expected,profile),attestationSha256:nodeEvidenceDigest(attestation),independentReportId:independent.id,independentReportSha256:nodeEvidenceDigest(independent),reviewerKeyId:nodeKeyId(reviewerPrivateKey),decision:matched?'EVIDENCE_ACCEPTED':'BLOCKED',status:matched?report.status:'INCONSISTENT',productionReady:false,deploymentAuthorized:false},reviewerPrivateKey);
 return {review,independent};
}
export function verifyNodeReview({review,independent,attestation,report,expected,profile,workerPublicKey,reviewerPublicKey}){
 try{
  if(!verifyNodeAttestation({attestation,report,expected,profile,workerPublicKey})||!reportValid(independent,profile)||independent.id===report.id)return false;
  const matched=matchingReports(report,independent);
  const body={version:1,...context(expected,profile),attestationSha256:nodeEvidenceDigest(attestation),independentReportId:independent.id,independentReportSha256:nodeEvidenceDigest(independent),reviewerKeyId:nodeKeyId(reviewerPublicKey),decision:matched?'EVIDENCE_ACCEPTED':'BLOCKED',status:matched?report.status:'INCONSISTENT',productionReady:false,deploymentAuthorized:false};
  return body.reviewerKeyId!==attestation.body.workerKeyId&&JSON.stringify(body)===JSON.stringify(review.body)&&signatureValid(review,reviewerPublicKey);
 }catch{return false;}
}
