import {createHash,randomUUID,verify} from 'node:crypto';
import {lstat} from 'node:fs/promises';
import {DatabaseSync} from 'node:sqlite';
import {requireProtectedDatabase} from './protected-config.js';
import {holdSqliteSupervisor} from './sqlite-supervisor.js';
import {buildMobileCancellationReview,cancellationIntent,cancellationRecordDigest,cancellationReviewed,
 ensureMobileCancellationReviews,mobileCancellationSnapshot,readMobileCancellationReview} from './mobile-cancellation-review.js';

const identifier=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$/;
const sha=/^[a-f0-9]{64}$/;
const uuid=/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const valid=(v,p)=>typeof v==='string'&&p.test(v);
const digest=value=>createHash('sha256').update(JSON.stringify(value)).digest('hex');
const keyId=key=>createHash('sha256').update(key.export({type:'spki',format:'der'})).digest('hex');
const exact=(value,keys)=>value&&typeof value==='object'&&!Array.isArray(value)&&Object.keys(value).sort().join(',')===keys;
const positive=v=>Number.isSafeInteger(v)&&v>0;
const timestamp=v=>Number.isSafeInteger(v)&&v>=0;

// A signed maintenance observation is separate from a mobile run receipt.
// The operator and reviewer attest that an isolated device was physically
// inspected and stopped/reset. We verify their signatures and scope, not
// the underlying physical observation itself.
function normalizeProof(proof){
 if(!exact(proof,'challengeId,cleanupVerified,deviceResetVerified,evidenceSha256,hostStopped,observedAt,schemaVersion,scopeSha256')||
    proof.schemaVersion!==1||!valid(proof.challengeId,uuid)||!valid(proof.scopeSha256,sha)||!valid(proof.evidenceSha256,sha)||
    !timestamp(proof.observedAt)||proof.hostStopped!==true||proof.cleanupVerified!==true||proof.deviceResetVerified!==true)
  throw Error('Complete rack maintenance observation required');
 return {schemaVersion:1,challengeId:proof.challengeId,scopeSha256:proof.scopeSha256,observedAt:proof.observedAt,
  evidenceSha256:proof.evidenceSha256,hostStopped:true,cleanupVerified:true,deviceResetVerified:true};
}
export function rackMaintenancePayload(proof){
 return Buffer.from('TestLab independently reviewed rack quarantine maintenance v1\0'+JSON.stringify(normalizeProof(proof)));
}
function validateTrust(operatorKey,reviewerKey){
 if(![operatorKey,reviewerKey].every(key=>key?.type==='public'&&key.asymmetricKeyType==='ed25519')||
    operatorKey.equals(reviewerKey))throw Error('Distinct pinned rack maintenance operator and reviewer keys required');
 return {operatorKeyId:keyId(operatorKey),reviewerKeyId:keyId(reviewerKey)};
}
function checkedSignatures(evidence,operatorKey,reviewerKey){
 if(!exact(evidence,'operatorSignature,proof,reviewerSignature'))throw Error('Signed rack maintenance evidence required');
 const proof=normalizeProof(evidence.proof),payload=rackMaintenancePayload(proof);
 for(const [key,signature] of [[operatorKey,evidence.operatorSignature],[reviewerKey,evidence.reviewerSignature]]){
  if(typeof signature!=='string'||!/^[A-Za-z0-9+/]{86}==$/.test(signature)||
     !verify(null,payload,key,Buffer.from(signature,'base64')))throw Error('Rack maintenance evidence signature invalid');
 }
 return proof;
}
async function privateIdentity(path,workspaceRoot){
 await requireProtectedDatabase(path,workspaceRoot);
 const row=await lstat(path,{bigint:true}); // do not create missing stores
 if(!row.isFile()||row.nlink!==1n||(row.mode&0o077n)!==0n||Number(row.uid)!==process.getuid())
  throw Error('Private existing rack and mobile queue databases required');
 return {dev:String(row.dev),ino:String(row.ino)};
}
async function noSidecars(path){
 for(const suffix of ['-journal','-wal','-shm']){
  try{await lstat(path+suffix);throw Error('Offline rack maintenance requires inactive stores without sidecars');}
  catch(error){if(error.code!=='ENOENT')throw error;}
 }
}
function checkedDevice(rack,jobs,deviceId){
 const device=rack.prepare('SELECT id,host,platform,state,fence,job FROM rack_devices WHERE id=?').get(deviceId);
 if(!device||device.state!=='QUARANTINED'||!valid(device.host,identifier)||!['android','ios'].includes(device.platform)||
    !positive(device.fence)||device.fence>=Number.MAX_SAFE_INTEGER||
    (device.job!==null&&!valid(device.job,identifier)))throw Error('Exact quarantined rack device required');
 // The previous coordinator must have completed its interruption handling.
 // A running token anywhere on this offline queue is unresolved, and a
 // bound queued job indicates a damaged queue, not an authorized release.
 if(jobs.prepare("SELECT 1 FROM mobile_jobs WHERE state='RUNNING' LIMIT 1").get())
  throw Error('Resolve running mobile jobs before rack maintenance');
 if(jobs.prepare(`SELECT 1 FROM mobile_jobs j JOIN mobile_dispatch d ON d.job=j.id
  WHERE d.device=? AND j.state='QUEUED' LIMIT 1`).get(device.id))throw Error('Rack maintenance bound queued job unresolved');
 const rows=jobs.prepare(`SELECT j.id,j.state,j.host,d.device,d.fence,d.job AS dispatchJob,
  j.token IS NULL AS tokenCleared
  FROM mobile_jobs j LEFT JOIN mobile_dispatch d ON d.job=j.id
  WHERE (d.device=? AND d.fence=?) OR j.id=? ORDER BY j.id LIMIT 2`).all(device.id,device.fence,device.job);
 const bound=jobs.prepare('SELECT job FROM mobile_dispatch WHERE device=? AND fence=? LIMIT 2').all(device.id,device.fence);
 if(bound.length!==rows.filter(row=>row.device===device.id&&row.fence===device.fence).length||
    bound.some(row=>!rows.some(job=>job.id===row.job)))throw Error('Rack maintenance dispatch ownership unavailable');
 if(rows.length>1||device.job!==null&&(rows.length!==1||rows[0].id!==device.job))throw Error('Rack maintenance queue binding unavailable');
 if(rows.some(row=>!valid(row.id,identifier)||!['BLOCKED','CANCEL_REQUESTED'].includes(row.state)||row.host!==device.host||row.dispatchJob!==row.id||row.tokenCleared!==1||
    !(row.device===device.id&&row.fence===device.fence||row.device===null&&row.fence===null&&row.id===device.job)))
  throw Error('Rack maintenance queue binding unresolved');
 // A failed rack release can clear the prior job from the rack row. Bind
 // any existing dispatch for this precise fence without inventing one.
 return {deviceId:device.id,host:device.host,platform:device.platform,fence:device.fence,priorJob:device.job,
  queueBindingSha256:digest(rows.map(row=>[row.id,row.state,row.host,row.device,row.fence]))};
}
function challengeScope({challengeId,device,issuedAt,expiresAt,storeSha256,trust}){
 return {schemaVersion:1,challengeId,...device,issuedAt,expiresAt,storeSha256,...trust};
}
function tx(db,fn){
 db.exec('BEGIN IMMEDIATE');
 try{const result=fn();db.exec('COMMIT');return result;}
 catch(error){db.exec('ROLLBACK');throw error;}
}

// Cross-store recovery is deliberately a separate replayable operation.
// RECOVER leaves the queue byte-for-byte unchanged. Only a consumed,
// independently signed receipt for the exact previous canceled dispatch
// can complete cancellation; no rack state is mutated in this phase.
function confirmCancellation(rack,jobs,{deviceId,jobId,challengeId,trust,storeSha256,operatorKey,reviewerKey,now}){
 const entry=rack.prepare(`SELECT scope,scope_sha,consumed,proof,operator_signature,reviewer_signature,
  recovered_at,recovered_fence FROM rack_maintenance WHERE challenge_id=?`).get(challengeId);
 if(!entry||entry.consumed!==1||!valid(entry.scope_sha,sha)||typeof entry.scope!=='string'||entry.scope.length>4096||
    typeof entry.proof!=='string'||entry.proof.length>4096)throw Error('Consumed maintenance receipt required');
 let prior,proof;
 try{prior=JSON.parse(entry.scope);proof=JSON.parse(entry.proof);}catch{throw Error('Invalid stored maintenance receipt');}
 const signed=checkedSignatures({proof,operatorSignature:entry.operator_signature,reviewerSignature:entry.reviewer_signature},operatorKey,reviewerKey);
 if(JSON.stringify(signed)!==entry.proof||signed.challengeId!==challengeId||signed.scopeSha256!==entry.scope_sha||
    prior.challengeId!==challengeId||prior.deviceId!==deviceId||
    !timestamp(prior.issuedAt)||!timestamp(prior.expiresAt)||prior.expiresAt-prior.issuedAt<1000||
    prior.expiresAt-prior.issuedAt>600000||!timestamp(entry.recovered_at)||entry.recovered_at>=prior.expiresAt||
    signed.observedAt<prior.issuedAt||signed.observedAt>entry.recovered_at||entry.recovered_at>now||
    !positive(prior.fence)||!positive(entry.recovered_fence)||entry.recovered_fence!==prior.fence+1)
  throw Error('Stored rack maintenance receipt inconsistent');
 const current=rack.prepare('SELECT id,host,platform,fence FROM rack_devices WHERE id=?').get(deviceId);
 if(!current||current.host!==prior.host||current.platform!==prior.platform||!positive(current.fence)||
    current.fence<entry.recovered_fence)throw Error('Recovered rack fence unavailable or rolled back');
 if(jobs.prepare("SELECT 1 FROM mobile_jobs WHERE state='RUNNING' LIMIT 1").get())
  throw Error('Resolve running mobile jobs before cancellation confirmation');
 return tx(jobs,()=>{
  ensureMobileCancellationReviews(jobs);
  const job=mobileCancellationSnapshot(jobs,jobId);
  if(![cancellationIntent.status,cancellationReviewed.status].includes(job.state)||
     job.result!==JSON.stringify(job.state===cancellationIntent.status?cancellationIntent:cancellationReviewed)||
     job.host!==prior.host||job.platform!==prior.platform||
     !(prior.priorJob===null||prior.priorJob===jobId)||
     !(job.dispatchDevice===deviceId&&job.dispatchFence===prior.fence||
       job.dispatchDevice===null&&job.dispatchFence===null&&prior.priorJob===jobId))
   throw Error('Cancellation is not bound to this recovered rack receipt');
  const queueBindingSha256=digest([[jobId,cancellationIntent.status,job.host,job.dispatchDevice,job.dispatchFence]]);
  const scope=challengeScope({challengeId,device:{deviceId,host:job.host,platform:job.platform,fence:prior.fence,
   priorJob:prior.priorJob,queueBindingSha256},issuedAt:prior.issuedAt,expiresAt:prior.expiresAt,storeSha256,trust});
  if(JSON.stringify(scope)!==entry.scope||digest(scope)!==entry.scope_sha)
   throw Error('Rack maintenance cancellation scope changed');
  const receipt={deviceId,rackFence:prior.fence,recoveredFence:entry.recovered_fence,challengeId,
   scopeSha256:entry.scope_sha,evidenceSha256:signed.evidenceSha256,
   rackReceiptSha256:digest([entry.scope,entry.proof,entry.operator_signature,entry.reviewer_signature,
    entry.recovered_at,entry.recovered_fence]),recoveredAt:entry.recovered_at,...trust};
  const result={status:cancellationReviewed.status,jobId,productionReady:false,deploymentAuthorized:false};
  if(job.state===cancellationReviewed.status){
   const previous=readMobileCancellationReview(jobs,jobId);
   if(!previous||JSON.stringify(previous)!==JSON.stringify(buildMobileCancellationReview(job,receipt,previous.confirmedAt)))
    throw Error('Previously confirmed cancellation has different review evidence');
   return {...result,replayed:true};
  }
  const record=buildMobileCancellationReview(job,receipt,now);
  // Unique challenge and job IDs + one queue transaction prevent a
  // different cancellation from consuming this physical maintenance.
  jobs.prepare('INSERT INTO mobile_cancellation_reviews VALUES(?,?,?,?)')
   .run(jobId,challengeId,JSON.stringify(record),cancellationRecordDigest(record));
  const update=jobs.prepare(`UPDATE mobile_jobs SET state=?,result=? WHERE id=? AND state=? AND token IS NULL
   AND result=?`).run(cancellationReviewed.status,JSON.stringify(cancellationReviewed),jobId,
   cancellationIntent.status,JSON.stringify(cancellationIntent));
  if(update.changes!==1||!readMobileCancellationReview(jobs,jobId))throw Error('Cancellation confirmation changed during review');
  return {...result,replayed:false};
 });
}

// Local operator only. Acquire the same supervisor lock as MobileJobs and
// access the queue read-only. No worker/tenant HTTP route uses this module.
// Hardware stop/reset, storage custody and no out-of-band USB commands are
// external maintenance responsibilities, not proved by the database.
export async function performOfflineRackMaintenance({
 action,rackDatabase,jobsDatabase,workspaceRoot,deviceId,operatorKey,reviewerKey,evidence,jobId,challengeId,clock=Date.now,ttlMs=600000
}={}){
 if(!['ISSUE','RECOVER','CONFIRM_CANCELLATION'].includes(action)||!valid(deviceId,identifier)||typeof clock!=='function'||
    typeof rackDatabase!=='string'||typeof jobsDatabase!=='string')
  throw Error('Invalid rack maintenance configuration');
 const confirming=action==='CONFIRM_CANCELLATION';
 if(confirming?(!valid(jobId,identifier)||!valid(challengeId,uuid)||evidence!==undefined):
    (jobId!==undefined||challengeId!==undefined))throw Error('Invalid cancellation confirmation configuration');
 const names=[rackDatabase,jobsDatabase,jobsDatabase+'.supervisor-lock'].flatMap(path=>['','-journal','-wal','-shm'].map(suffix=>path+suffix));
 if(new Set(names).size!==names.length)throw Error('Separate rack and queue state and lock paths required');
 if(!positive(ttlMs)||ttlMs<1000||ttlMs>600000)throw Error('Invalid rack maintenance challenge lifetime');
 const trust=validateTrust(operatorKey,reviewerKey);
 const identities=await Promise.all([privateIdentity(rackDatabase,workspaceRoot),privateIdentity(jobsDatabase,workspaceRoot)]);
 if(identities[0].dev===identities[1].dev&&identities[0].ino===identities[1].ino)throw Error('Separate rack and mobile queue stores required');
 const storeSha256=digest([rackDatabase,jobsDatabase,...identities]);
 await noSidecars(jobsDatabase+'.supervisor-lock');
 const unlock=holdSqliteSupervisor(jobsDatabase,'Mobile coordinator must be stopped before rack maintenance');
 let rack,jobs;
 try{
  for(const [index,path] of [rackDatabase,jobsDatabase].entries()){
   if(JSON.stringify(await privateIdentity(path,workspaceRoot))!==JSON.stringify(identities[index]))throw Error('Rack maintenance store identity changed');
   await noSidecars(path);
  }
  rack=new DatabaseSync(rackDatabase,{readOnly:confirming});
  jobs=new DatabaseSync(jobsDatabase,{readOnly:!confirming});
  if(confirming){
   rack.exec('PRAGMA busy_timeout=5000; BEGIN');
   jobs.exec('PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL;');
  }else rack.exec('PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL;');
  const now=clock();
  if(!timestamp(now)||!timestamp(now+ttlMs))throw Error('Invalid rack maintenance clock');
  if(confirming)return confirmCancellation(rack,jobs,{deviceId,jobId,challengeId,trust,storeSha256,operatorKey,reviewerKey,now});
  const signed=action==='RECOVER'?checkedSignatures(evidence,operatorKey,reviewerKey):null;
  return tx(rack,()=>{
   // Require an existing rack and queue schema before creating the
   // maintenance-only journal. A replacement/missing schema fails closed.
   const device=checkedDevice(rack,jobs,deviceId);
   rack.exec(`CREATE TABLE IF NOT EXISTS rack_maintenance(
    challenge_id TEXT PRIMARY KEY, scope TEXT NOT NULL, scope_sha TEXT NOT NULL,
    consumed INTEGER NOT NULL DEFAULT 0 CHECK(consumed IN (0,1)),
    proof TEXT,operator_signature TEXT,reviewer_signature TEXT,recovered_at INTEGER,
    recovered_fence INTEGER);`);
   if(action==='ISSUE'){
    const challenge=challengeScope({challengeId:randomUUID(),device,issuedAt:now,expiresAt:now+ttlMs,storeSha256,trust});
    const scopeSha256=digest(challenge);
    rack.prepare('INSERT INTO rack_maintenance(challenge_id,scope,scope_sha) VALUES(?,?,?)')
     .run(challenge.challengeId,JSON.stringify(challenge),scopeSha256);
    return {...challenge,scopeSha256,productionReady:false,deploymentAuthorized:false};
   }
   const entry=rack.prepare('SELECT scope,scope_sha,consumed FROM rack_maintenance WHERE challenge_id=?').get(signed.challengeId);
   if(!entry||entry.consumed!==0||entry.scope_sha!==signed.scopeSha256)throw Error('Rack maintenance challenge unavailable');
   const prior=JSON.parse(entry.scope);
   if(!timestamp(prior.issuedAt)||!timestamp(prior.expiresAt)||prior.expiresAt<=now||prior.issuedAt>now||
      prior.expiresAt-prior.issuedAt<1000||prior.expiresAt-prior.issuedAt>600000||
      signed.observedAt<prior.issuedAt||signed.observedAt>now)throw Error('Rack maintenance challenge or observation expired');
   const current=challengeScope({challengeId:signed.challengeId,device,issuedAt:prior.issuedAt,expiresAt:prior.expiresAt,storeSha256,trust});
   if(JSON.stringify(current)!==entry.scope||digest(current)!==entry.scope_sha)throw Error('Rack maintenance challenge scope changed');
   const updated=rack.prepare(`UPDATE rack_devices SET state='IDLE',fence=fence+1,seen=0,
    token=NULL,job=NULL,expires=NULL WHERE id=? AND host=? AND platform=? AND fence=? AND state='QUARANTINED'
    RETURNING fence`).get(device.deviceId,device.host,device.platform,device.fence);
   if(!updated||updated.fence!==device.fence+1)throw Error('Quarantine changed during rack maintenance');
   const consumed=rack.prepare(`UPDATE rack_maintenance SET consumed=1,proof=?,operator_signature=?,reviewer_signature=?,
    recovered_at=?,recovered_fence=? WHERE challenge_id=? AND consumed=0`)
    .run(JSON.stringify(signed),evidence.operatorSignature,evidence.reviewerSignature,now,updated.fence,signed.challengeId);
   if(consumed.changes!==1)throw Error('Rack maintenance challenge already consumed');
   return {status:'RECOVERY_REVIEWED',deviceId:device.deviceId,fence:updated.fence,
    requiresFreshHostInventory:true,physicalAcceptance:false,productionReady:false,deploymentAuthorized:false};
  });
 }finally{try{jobs?.close();}finally{try{rack?.close();}finally{unlock();}}}
}
