import {createHash,verify} from 'node:crypto';
const hash=x=>createHash('sha256').update(x).digest('hex');
const sha=/^[a-f0-9]{64}$/;
export function observationDigest(task,result){
 return hash(JSON.stringify({taskId:task.taskId,revisionSha256:task.revisionSha256,policySha256:task.policySha256,chunkId:task.chunkId,chunkSha256:task.chunkSha256,status:result.status,summary:result.summary}));
}
export function canonicalReviewEvidence(task,result,evidence){
 if(!evidence||typeof evidence.reviewerId!=='string'||!/^[A-Za-z0-9_.:-]{1,128}$/.test(evidence.reviewerId)||typeof evidence.reviewerDefinitionSha256!=='string'||!sha.test(evidence.reviewerDefinitionSha256)||evidence.observationSha256!==observationDigest(task,result)||evidence.chunkSha256!==task.chunkSha256||evidence.accepted!==true)throw Error('Invalid review evidence');
 const canonical={reviewerId:evidence.reviewerId,reviewerDefinitionSha256:evidence.reviewerDefinitionSha256,observationSha256:evidence.observationSha256,chunkSha256:evidence.chunkSha256,accepted:true};
 if(evidence.signedReview!==undefined){
  const r=evidence.signedReview;
  if(!r||Object.keys(r).sort().join(',')!=='reviewerKeySha256,runId,signature,tenantId'||typeof r.tenantId!=='string'||!/^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/.test(r.tenantId)||typeof r.runId!=='string'||!/^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/.test(r.runId)||
    typeof r.reviewerKeySha256!=='string'||!sha.test(r.reviewerKeySha256)||typeof r.signature!=='string'||!/^[A-Za-z0-9+/]{86}==$/.test(r.signature)||Buffer.from(r.signature,'base64').toString('base64')!==r.signature)throw Error('Invalid signed map review evidence');
  canonical.signedReview={tenantId:r.tenantId,runId:r.runId,reviewerKeySha256:r.reviewerKeySha256,signature:r.signature};
 }
 return canonical;
}

export function canonicalReuseEvidence(task, evidence) {
 if (!evidence || typeof evidence.baselineRunId !== 'string' ||
     !/^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/.test(evidence.baselineRunId) ||
     ![evidence.baselineRevisionSha256, evidence.baselineTaskId,
       evidence.baselineObservationSha256, evidence.dependencyPlanSha256]
       .every(value => typeof value === 'string' && sha.test(value)) ||
     evidence.baselineRevisionSha256 === task.revisionSha256 ||
     evidence.baselineTaskId === task.taskId) {
  throw Error('Invalid incremental reuse evidence');
 }
 const {baselineRunId, baselineRevisionSha256, baselineTaskId, baselineObservationSha256, dependencyPlanSha256} = evidence;
 return {baselineRunId, baselineRevisionSha256, baselineTaskId, baselineObservationSha256, dependencyPlanSha256};
}

export function hcieMapReviewerKeySha256(key){
 if(key?.type!=='public'||key.asymmetricKeyType!=='ed25519')throw Error('Ed25519 public map reviewer key required');
 return hash(key.export({type:'spki',format:'der'}));
}
export function hcieMapReviewPayload({scope,reviewerId,reviewerDefinitionSha256,reviewerKeySha256,observationSha256,chunkSha256}={}){
 if(!scope||![scope.tenantId,scope.runId].every(x=>typeof x==='string'&&/^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/.test(x))||
 ![scope.taskId,scope.revisionSha256,scope.policySha256,chunkSha256,reviewerDefinitionSha256,reviewerKeySha256,observationSha256].every(x=>typeof x==='string'&&sha.test(x))||typeof reviewerId!=='string'||!/^[A-Za-z0-9_.:-]{1,128}$/.test(reviewerId))throw Error('Invalid map review signing scope');
 return Buffer.from('TestLab signed HCIE map review v1\0'+JSON.stringify({tenantId:scope.tenantId,runId:scope.runId,taskId:scope.taskId,revisionSha256:scope.revisionSha256,policySha256:scope.policySha256,chunkSha256,reviewerId,reviewerDefinitionSha256,reviewerKeySha256,observationSha256,accepted:true}));
}
export function verifySignedHcieMapReview(evidence,scope,authority){
 try{
  const r=evidence?.signedReview;
  if(!r||evidence.accepted!==true||evidence.reviewerId!==authority.reviewerId||evidence.reviewerDefinitionSha256!==authority.reviewerDefinitionSha256||r.tenantId!==scope.tenantId||r.runId!==scope.runId||r.reviewerKeySha256!==hcieMapReviewerKeySha256(authority.publicKey))return false;
  return verify(null,hcieMapReviewPayload({scope,reviewerId:evidence.reviewerId,reviewerDefinitionSha256:evidence.reviewerDefinitionSha256,reviewerKeySha256:r.reviewerKeySha256,observationSha256:evidence.observationSha256,chunkSha256:evidence.chunkSha256}),authority.publicKey,Buffer.from(r.signature,'base64'));
 }catch{return false;}
}
