import {createHash} from 'node:crypto';

const id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$/;
const sha=/^[a-f0-9]{64}$/;
const uuid=/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const valid=(value,pattern)=>typeof value==='string'&&pattern.test(value);
const positive=value=>Number.isSafeInteger(value)&&value>0;
const timestamp=value=>Number.isSafeInteger(value)&&value>=0;
export const cancellationIntent=Object.freeze({status:'CANCEL_REQUESTED',
 reason:'Cancellation requested, termination and cleanup unconfirmed',productionReady:false,deploymentAuthorized:false});
export const cancellationReviewed=Object.freeze({status:'CANCELLED_CONFIRMED',
 reason:'Cancellation cleanup confirmed by reviewed offline maintenance',productionReady:false,deploymentAuthorized:false});
export const cancellationRecordDigest=value=>createHash('sha256').update(JSON.stringify(value)).digest('hex');

export function ensureMobileCancellationReviews(db){
 db.exec(`CREATE TABLE IF NOT EXISTS mobile_cancellation_reviews(
  job_id TEXT PRIMARY KEY, challenge_id TEXT UNIQUE NOT NULL,
  record TEXT NOT NULL, record_sha TEXT NOT NULL);`);
}

// Callers use the existing protected mobile queue, not a worker-supplied
// scope. The admission binding also follows the original managed tenant and
// subject; the existing managed API still checks that full binding on read.
export function mobileCancellationSnapshot(db,jobId){
 if(!valid(jobId,id))throw Error('Invalid cancellation job');
 const modes=db.prepare('SELECT id,mode FROM mobile_queue_mode LIMIT 2').all();
 if(modes.length!==1||modes[0].id!==1||!['MANAGED','OPERATOR'].includes(modes[0].mode))
  throw Error('Mobile cancellation queue mode unavailable');
 const row=db.prepare(`SELECT j.id AS jobId,j.profile,j.platform,j.created,j.host,j.state,j.result,
  j.token IS NULL AS tokenCleared,d.definition,d.device AS dispatchDevice,d.fence AS dispatchFence
  FROM mobile_jobs j JOIN mobile_dispatch d ON d.job=j.id WHERE j.id=?`).get(jobId);
 if(!row||!valid(row.profile,id)||!valid(row.host,id)||!['android','ios'].includes(row.platform)||
    !timestamp(row.created)||!valid(row.definition,sha)||row.tokenCleared!==1||
    !(row.dispatchDevice===null&&row.dispatchFence===null||valid(row.dispatchDevice,id)&&positive(row.dispatchFence)))
  throw Error('Mobile cancellation dispatch binding unavailable');
 let managedBinding=null;
 if(modes[0].mode==='MANAGED'){
  const m=db.prepare('SELECT binding FROM mobile_managed_jobs WHERE job=?').get(jobId);
  if(!valid(m?.binding,sha))throw Error('Mobile cancellation managed binding unavailable');
  managedBinding=m.binding;
 }
 return {...row,managedBinding};
}

function jobFields(job){
 return {jobId:job.jobId,profile:job.profile,platform:job.platform,created:job.created,
  host:job.host,definition:job.definition,dispatchDevice:job.dispatchDevice,
  dispatchFence:job.dispatchFence,managedBinding:job.managedBinding};
}
export function buildMobileCancellationReview(job,receipt,confirmedAt){
 const value={schemaVersion:1,...jobFields(job),deviceId:receipt.deviceId,rackFence:receipt.rackFence,
  recoveredFence:receipt.recoveredFence,challengeId:receipt.challengeId,scopeSha256:receipt.scopeSha256,
  evidenceSha256:receipt.evidenceSha256,rackReceiptSha256:receipt.rackReceiptSha256,
  recoveredAt:receipt.recoveredAt,confirmedAt,operatorKeyId:receipt.operatorKeyId,reviewerKeyId:receipt.reviewerKeyId};
 if(!valid(value.deviceId,id)||!positive(value.rackFence)||!positive(value.recoveredFence)||
    value.recoveredFence!==value.rackFence+1||!valid(value.challengeId,uuid)||
    ![value.scopeSha256,value.evidenceSha256,value.rackReceiptSha256,value.operatorKeyId,value.reviewerKeyId]
      .every(field=>valid(field,sha))||value.operatorKeyId===value.reviewerKeyId||
    !timestamp(value.recoveredAt)||!timestamp(value.confirmedAt)||value.confirmedAt<value.recoveredAt||
    value.recoveredAt<value.created||
    !(value.dispatchDevice===null||value.dispatchDevice===value.deviceId&&value.dispatchFence===value.rackFence))
  throw Error('Invalid reviewed mobile cancellation binding');
 return value;
}

// Verify the exact persisted protected-queue projection on every UI/retention
// read. The offline command has verified the two actual signatures against
// pinned keys and retains the full signed receipt separately in rack storage.
// This digest-bound projection does not re-verify the raw rack signatures or
// authorize a test result, data erasure, or physical acceptance.
export function readMobileCancellationReview(db,jobId){
 try{
  const job=mobileCancellationSnapshot(db,jobId);
  if(job.state!==cancellationReviewed.status||job.result!==JSON.stringify(cancellationReviewed))return null;
  const row=db.prepare('SELECT challenge_id,record,record_sha FROM mobile_cancellation_reviews WHERE job_id=?').get(jobId);
  if(!row||typeof row.record!=='string'||row.record.length>4096||!valid(row.record_sha,sha))return null;
  const record=JSON.parse(row.record);
  const normalized=buildMobileCancellationReview(job,record,record.confirmedAt);
  if(row.challenge_id!==record.challengeId||JSON.stringify(normalized)!==row.record||
     cancellationRecordDigest(normalized)!==row.record_sha)return null;
  return normalized;
 }catch{return null;}
}
