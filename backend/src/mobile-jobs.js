import {DatabaseSync} from 'node:sqlite';
import {createHash,randomUUID} from 'node:crypto';
import {holdSqliteSupervisor} from './sqlite-supervisor.js';
import {verifyMobileJourneyReceipt} from './mobile-journey-execution-profile.js';

const digest=x=>createHash('sha256').update(x).digest('hex');
const fingerprint=key=>digest(key.export({type:'spki',format:'der'}));
const validDigest=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const signedDevice=(platform,device)=>platform==='ios'?'ios:'+device:device;

const id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$/;
const valid=x=>typeof x==='string'&&id.test(x);
const outcome=(status,reason)=>({status,reason,productionReady:false,deploymentAuthorized:false});
export class MobileAdmissionError extends Error {
 constructor(status,code){super(code);this.status=status;this.code=code;}
}

// Only operator-configured profiles are executable. One coordinator owns the
// queue. Neither restarts nor a missing worker authorize execution replay.
export class MobileJobs{
 #db;#profiles;#clock;#issueChallenge;#release;
 constructor(path,{profiles,clock=Date.now,workerPublicKey,reviewerPublicKey,issueChallenge}={}){
  if(![workerPublicKey,reviewerPublicKey].every(key=>key?.type==='public'&&key.asymmetricKeyType==='ed25519')||
     workerPublicKey.equals(reviewerPublicKey)||typeof issueChallenge!=='function')throw Error('Independent mobile review required');
  this.#issueChallenge=issueChallenge;
  if(typeof path!=='string'||!path||path===':memory:'||!Array.isArray(profiles)||!profiles.length)throw Error('Persistent jobs and trusted profiles required');
  this.#clock=clock;
  this.#profiles=new Map();
  for(const p of profiles){
   if(!valid(p?.id)||!['android','ios'].includes(p.platform)||this.#profiles.has(p.id))throw Error('Invalid profile');
   const {id,platform,buildSha256,flowSha256}=p;
   if(!validDigest(buildSha256)||!validDigest(flowSha256))throw Error('Mobile build and flow digests required');
   const definition=digest(JSON.stringify([id,platform,buildSha256,flowSha256,fingerprint(workerPublicKey),fingerprint(reviewerPublicKey)]));
   this.#profiles.set(id,{platform,definition,buildSha256,flowSha256,workerPublicKey,reviewerPublicKey,workerKeyId:fingerprint(workerPublicKey)});
  }
  this.#db=new DatabaseSync(path);
  try{
   this.#release=holdSqliteSupervisor(path,'Mobile coordinator lock unavailable');
   this.#initialize();
  }catch(error){
   this.#db.close();
   this.#release?.();
   throw error;
  }
 }
 #initialize(){
  this.#db.exec(`PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL;
   CREATE TABLE IF NOT EXISTS mobile_jobs(id TEXT PRIMARY KEY,profile TEXT NOT NULL,platform TEXT NOT NULL,state TEXT NOT NULL,host TEXT,token TEXT,result TEXT,created INTEGER NOT NULL);
   CREATE INDEX IF NOT EXISTS mobile_jobs_queue ON mobile_jobs(state,platform,created);
   CREATE TABLE IF NOT EXISTS mobile_dispatch(job TEXT PRIMARY KEY,definition TEXT NOT NULL,deadline INTEGER,device TEXT,fence INTEGER,receipt TEXT);
   CREATE TABLE IF NOT EXISTS mobile_requests(request_id TEXT PRIMARY KEY,job TEXT NOT NULL UNIQUE);
   CREATE INDEX IF NOT EXISTS mobile_dispatch_expiry ON mobile_dispatch(deadline);`);
  this.#db.prepare("UPDATE mobile_jobs SET state='BLOCKED',token=NULL,result=? WHERE state='RUNNING'").run(JSON.stringify(outcome('BLOCKED','Coordinator restarted')));
  // A removed or retargeted profile must not silently execute queued work.
  for(const row of this.#db.prepare(`SELECT id,profile,platform,definition FROM mobile_jobs
   LEFT JOIN mobile_dispatch ON id=job WHERE state='QUEUED'`).all()){
   const profile=this.#profiles.get(row.profile);
   if(!profile||profile.platform!==row.platform||profile.definition!==row.definition)
    this.#db.prepare("UPDATE mobile_jobs SET state='BLOCKED',result=? WHERE id=?").run(JSON.stringify(outcome('BLOCKED','Profile unavailable or changed')),row.id);
  }
 }
 #expire(){
  this.#db.prepare(`UPDATE mobile_jobs SET state='BLOCKED',token=NULL,result=?
   WHERE state='RUNNING' AND EXISTS(SELECT job FROM mobile_dispatch WHERE job=id AND deadline<=?)`)
   .run(JSON.stringify(outcome('BLOCKED','Worker heartbeat expired')),this.#clock());
 }
 catalog(){
  return {schemaVersion:1,scope:'OPERATOR_MOBILE_PROFILES',productionReady:false,deploymentAuthorized:false,
   profiles:Array.from(this.#profiles,([profileId,{platform,definition,buildSha256,flowSha256}])=>
    ({profileId,platform,definitionSha256:definition,buildSha256,flowSha256}))
    .sort((a,b)=>a.profileId<b.profileId?-1:a.profileId>b.profileId?1:0)};
 }
 submit(profileId,approval){
  if(!this.#profiles.has(profileId))throw Error('Unknown profile');
  const jobId=randomUUID(),{platform,definition}=this.#profiles.get(profileId);
  if(approval!==undefined){
   if(!approval||typeof approval.requestId!=='string'||!/^[a-f0-9]{32}$/.test(approval.requestId)||
      !validDigest(approval.definitionSha256))throw new MobileAdmissionError(400,'INVALID_MOBILE_APPROVAL');
   if(approval.definitionSha256!==definition)throw new MobileAdmissionError(409,'MOBILE_PROFILE_CHANGED');
  }
  this.#db.exec('BEGIN IMMEDIATE');
  try{
   if(approval){
    const prior=this.#db.prepare('SELECT job FROM mobile_requests WHERE request_id=?').get(approval.requestId);
    if(prior){
     const previous=this.get(prior.job);
     if(!previous||previous.profileId!==profileId||previous.definitionSha256!==definition||previous.platform!==platform)
      throw new MobileAdmissionError(409,'MOBILE_REQUEST_CONFLICT');
     this.#db.exec('COMMIT');
     return previous;
    }
   }
   this.#expire();
   if(this.#db.prepare("SELECT COUNT(*) AS n FROM mobile_jobs WHERE state IN ('QUEUED','RUNNING')").get().n>=100)
    throw new MobileAdmissionError(429,'MOBILE_QUEUE_FULL');
   this.#db.prepare("INSERT INTO mobile_jobs(id,profile,platform,state,created) VALUES (?,?,?,'QUEUED',?)").run(jobId,profileId,platform,this.#clock());
   this.#db.prepare('INSERT INTO mobile_dispatch(job,definition) VALUES (?,?)').run(jobId,definition);
   if(approval)this.#db.prepare('INSERT INTO mobile_requests(request_id,job) VALUES (?,?)').run(approval.requestId,jobId);
   this.#db.exec('COMMIT');
   return {jobId,profileId,platform,state:'QUEUED',...(approval?{definitionSha256:definition,result:null}:{})};
  }catch(e){this.#db.exec('ROLLBACK');throw e;}
 }
 cancel(jobId){
  if(!valid(jobId))return null;
  this.#expire();
  this.#db.prepare(`UPDATE mobile_jobs SET token=NULL,
   result=CASE state WHEN 'QUEUED' THEN ? ELSE ? END,
   state=CASE state WHEN 'QUEUED' THEN 'CANCELLED' ELSE 'CANCEL_REQUESTED' END
   WHERE id=? AND state IN ('QUEUED','RUNNING')`).run(
    JSON.stringify(outcome('CANCELLED','Cancelled before dispatch')),
    JSON.stringify(outcome('CANCEL_REQUESTED','Cancellation requested, termination and cleanup unconfirmed')),jobId);
  return this.get(jobId);
 }
 claim({host,platform}){
  if(!valid(host)||!['android','ios'].includes(platform))throw Error('Invalid worker');
  this.#expire();
  const token=randomUUID();
  this.#db.exec('BEGIN IMMEDIATE');
  try{
   // Reserve only one outstanding allocation per host/platform. A poll
   // racing the previous claim cannot consume the rest of the queue.
   const row=this.#db.prepare(`UPDATE mobile_jobs SET state='RUNNING',host=?,token=?
    WHERE id=(SELECT id FROM mobile_jobs WHERE state='QUEUED' AND platform=? ORDER BY created,id LIMIT 1)
    AND NOT EXISTS(SELECT 1 FROM mobile_jobs JOIN mobile_dispatch ON job=id
      WHERE host=? AND platform=? AND state='RUNNING' AND device IS NULL)
    RETURNING id,profile,platform`).get(host,token,platform,host,platform);
   if(row)this.#db.prepare('UPDATE mobile_dispatch SET deadline=? WHERE job=?').run(this.#clock()+30000,row.id);
   this.#db.exec('COMMIT');
   return row?{jobId:row.id,profileId:row.profile,platform:row.platform,host,token}:null;
  }catch(e){this.#db.exec('ROLLBACK');throw e;}
 }
 #running({jobId,host,token}){
  if(!valid(jobId)||!valid(host)||!valid(token))return null;
  this.#expire();
  return this.#db.prepare(`SELECT profile,platform,device,fence,definition,receipt FROM mobile_jobs JOIN mobile_dispatch ON job=id
   WHERE id=? AND host=? AND token=? AND state='RUNNING'`).get(jobId,host,token);
 }
 heartbeat(job,rack){
  const row=this.#running(job);
  if(!row)return false;
  if(row.device!==null&&!row.receipt&&!rack.active(job,row.device,row.fence))return false;
  this.#db.prepare('UPDATE mobile_dispatch SET deadline=? WHERE job=?').run(this.#clock()+30000,job.jobId);
  return true;
 }
 async allocate(job,rack,allowed){
  const row=this.#running(job);
  if(!row||row.platform!==job.platform||row.device!==null)return null;
  const lease=rack.claim({...job,ttlMs:300000,allowed});
  if(!lease)return null;
  this.#db.prepare('UPDATE mobile_dispatch SET device=?,fence=? WHERE job=?').run(lease.deviceId,lease.fence,job.jobId);
  const {buildSha256,flowSha256}=this.#profiles.get(row.profile);
  const expected={challengeId:job.jobId,deviceId:signedDevice(row.platform,lease.deviceId),buildSha256,flowSha256};
  try{
   const challenge=await this.#issueChallenge({...expected});
   if(Object.keys(expected).some(key=>challenge?.[key]!==expected[key])||
      !this.#running(job)||!rack.active(job,lease.deviceId,lease.fence))throw Error('Dispatch no longer authorized');
   return {...lease,challenge:expected};
  }catch{
   rack.finish({...lease,cleanupVerified:false});
   return null;
  }
 }
 #verified(jobId,row,receipt){
  const profile=this.#profiles.get(row.profile);
  return !!profile&&profile.definition===row.definition&&profile.platform===row.platform&&valid(row.device)&&
   verifyMobileJourneyReceipt(receipt,jobId,{...profile,signedDeviceId:signedDevice(row.platform,row.device)});
 }
 release(job,lease,rack,receipt){
  const row=this.#running(job);
  const clean=!!row&&row.device===lease.deviceId&&row.fence===lease.fence&&lease.cleanupVerified===true&&
   this.#verified(job.jobId,row,receipt);
  if(!rack.finish({...lease,cleanupVerified:clean})||!clean)return false;
  this.#db.prepare('UPDATE mobile_dispatch SET receipt=? WHERE job=?').run(JSON.stringify(receipt),job.jobId);
  return true;
 }
 #hasReceipt(jobId,row){
  try{return !!row.receipt&&this.#verified(jobId,row,JSON.parse(row.receipt));}catch{return false;}
 }
 finish({jobId,host,token,result}){
  const row=this.#running({jobId,host,token});
  if(!row)return false;
  const reviewed=result?.status==='EVIDENCE_REVIEWED'&&result.rackReleased===true&&this.#hasReceipt(jobId,row);
  const state=reviewed?'REVIEWED':'BLOCKED';
  const body=outcome(state,reviewed?null:'Execution, review or cleanup incomplete');
  return this.#db.prepare("UPDATE mobile_jobs SET state=?,result=?,token=NULL WHERE id=? AND host=? AND token=? AND state='RUNNING'").run(state,JSON.stringify(body),jobId,host,token).changes===1;
 }
 get(jobId){
  if(!valid(jobId))return null;
  this.#expire();
  const r=this.#db.prepare(`SELECT id,profile,platform,state,result,definition,device,receipt
   FROM mobile_jobs LEFT JOIN mobile_dispatch ON id=job WHERE id=?`).get(jobId);
  if(!r)return null;
  const job={jobId:r.id,profileId:r.profile,platform:r.platform,definitionSha256:r.definition};
  if(r.state==='REVIEWED'){
   if(!this.#hasReceipt(jobId,r))
    return {...job,state:'BLOCKED',result:outcome('BLOCKED','Independent receipt unavailable or inconsistent')};
   return {...job,state:'REVIEWED',result:outcome('REVIEWED',null)};
  }
  return {...job,state:r.state,result:r.result?JSON.parse(r.result):null};
 }
 close(){this.#db.close();this.#release();}
}

// Trusted worker callback resolves profile to immutable local configuration and
// runs the appropriate reviewed supervisor. A rack lease is mandatory.
export async function runMobileJob({job,rackClient,execute}){
 if(!job||typeof rackClient?.claim!=='function'||typeof rackClient?.finish!=='function'||typeof execute!=='function')throw Error('Invalid worker configuration');
 let lease,report,rackReleased=false;
 try{
  ({lease}=await rackClient.claim({platform:job.platform,jobId:job.jobId,jobToken:job.token}));
  if(!lease||lease.jobId!==job.jobId||lease.host!==job.host)throw Error('No matching rack lease');
  report=await execute({profileId:job.profileId,platform:job.platform,deviceId:lease.deviceId,journalRunId:job.jobId,reviewChallenge:lease.challenge});
 }catch{report={status:'BLOCKED'};}
 finally{
  if(lease){try{
   const clean=report?.status==='EVIDENCE_REVIEWED'&&report.report?.cleanupVerified===true&&report.report?.leaseReleased===true;
   const receipt=clean?{
    manifest:job.platform==='ios'?report.manifest:report.report.journeyReport?.evidenceManifest,
    attestation:report.attestation,review:report.review,
   }:undefined;
   const result=await rackClient.finish({...lease,jobToken:job.token,cleanupVerified:clean,receipt});
   rackReleased=clean&&result.accepted===true;
  }catch{rackReleased=false;}}
 }
 return {status:rackReleased?'EVIDENCE_REVIEWED':'BLOCKED',rackReleased,productionReady:false,deploymentAuthorized:false};
}
