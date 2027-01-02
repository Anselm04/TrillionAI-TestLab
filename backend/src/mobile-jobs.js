import {AccessError,requirePermission} from './api-access.js';
import {DatabaseSync} from 'node:sqlite';
import {createHash,randomUUID} from 'node:crypto';
import {holdSqliteSupervisor} from './sqlite-supervisor.js';
import {verifyMobileJourneyReceipt} from './mobile-journey-execution-profile.js';
import {cancellationReviewed,ensureMobileCancellationReviews,readMobileCancellationReview} from './mobile-cancellation-review.js';

const digest=x=>createHash('sha256').update(x).digest('hex');
const fingerprint=key=>digest(key.export({type:'spki',format:'der'}));
const validDigest=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const signedDevice=(platform,device)=>platform==='ios'?'ios:'+device:device;

const id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$/;
const valid=x=>typeof x==='string'&&id.test(x);
const managedDigest=row=>digest(JSON.stringify(['testlab-managed-mobile-v1',row.jobId,row.tenantId,
 row.userId,row.project,row.aal2,row.sessionSha256,row.expiresAt,row.requestId,
 row.profileId,row.platform,row.definition,row.created]));
const outcome=(status,reason)=>({status,reason,productionReady:false,deploymentAuthorized:false});
// Managed API readers receive only coordinator-generated summaries. A
// damaged result column must never become a second evidence disclosure path.
const summaries={
 restarted:outcome('BLOCKED','Coordinator restarted'),
 changed:outcome('BLOCKED','Profile unavailable or changed'),
 denied:outcome('BLOCKED','Mobile dispatch authorization unavailable or expired'),
 expired:outcome('BLOCKED','Mobile authorization expired'),
 timedOut:outcome('BLOCKED','Worker heartbeat expired'),
 cancelled:outcome('CANCELLED','Cancelled before dispatch'),
 stopping:outcome('CANCEL_REQUESTED','Cancellation requested, termination and cleanup unconfirmed'),
 incomplete:outcome('BLOCKED','Execution, review or cleanup incomplete'),
};
const storedSummaries=new Map(Object.values(summaries).map(body=>[JSON.stringify(body),body]));
export class MobileAdmissionError extends Error {
 constructor(status,code){super(code);this.status=status;this.code=code;}
}

// Only operator-configured profiles are executable. One coordinator owns the
// queue. Neither restarts nor a missing worker authorize execution replay.
export class MobileJobs{
 #db;#profiles;#clock;#issueChallenge;#release;#mayDispatch;#tenantLimit;#closed=false;
 constructor(path,{profiles,clock=Date.now,workerPublicKey,reviewerPublicKey,issueChallenge,managed}={}){
  if(managed!==undefined){
   if(typeof managed?.mayDispatch!=='function')throw Error('Managed mobile authorization required');
   this.#tenantLimit=managed.tenantLimit===undefined?10:managed.tenantLimit;
   if(!Number.isSafeInteger(this.#tenantLimit)||this.#tenantLimit<1||this.#tenantLimit>100)
    throw Error('Invalid managed mobile tenant limit');
   this.#mayDispatch=managed.mayDispatch;
  }
  if(![workerPublicKey,reviewerPublicKey].every(key=>key?.type==='public'&&key.asymmetricKeyType==='ed25519')||
     workerPublicKey.equals(reviewerPublicKey)||typeof issueChallenge!=='function')throw Error('Independent mobile review required');
  this.#issueChallenge=issueChallenge;
  if(typeof path!=='string'||!path||path===':memory:'||!Array.isArray(profiles)||!profiles.length)throw Error('Persistent jobs and trusted profiles required');
  this.#clock=clock;
  this.#profiles=new Map();
  const counts=new Map();
  for(const p of profiles){
   if(!valid(p?.id)||!['android','ios'].includes(p.platform)||this.#profiles.has(p.id))throw Error('Invalid profile');
   const {id,platform,buildSha256,flowSha256}=p;
   if(!validDigest(buildSha256)||!validDigest(flowSha256))throw Error('Mobile build and flow digests required');
   const approved=[id,platform,buildSha256,flowSha256,fingerprint(workerPublicKey),fingerprint(reviewerPublicKey)];
   const scope={};
   if(this.#mayDispatch){
    if(!valid(p.tenantId)||!valid(p.project))throw Error('Managed mobile tenant and project required');
    scope.tenantId=p.tenantId;
    scope.project=p.project;
    approved.push('managed-v1',scope.tenantId,scope.project);
   }
   const count=(counts.get(scope.tenantId)??0)+1;
   if(count>500)throw Error('Mobile profile catalog limit exceeded');
   counts.set(scope.tenantId,count);
   const definition=digest(JSON.stringify(approved));
   this.#profiles.set(id,{...scope,platform,definition,buildSha256,flowSha256,workerPublicKey,reviewerPublicKey,workerKeyId:fingerprint(workerPublicKey)});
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
 #mode(){
  // Bind mode before restart recovery can alter any prior job. An existing
  // operator store with jobs cannot be adopted as a managed queue.
  const mode=this.#mayDispatch?'MANAGED':'OPERATOR';
  this.#db.exec('BEGIN IMMEDIATE');
  try{
   this.#db.exec(`CREATE TABLE IF NOT EXISTS mobile_queue_mode(
    id INTEGER PRIMARY KEY CHECK(id=1),mode TEXT NOT NULL CHECK(mode IN ('OPERATOR','MANAGED')))`);
   const previous=this.#db.prepare('SELECT mode FROM mobile_queue_mode WHERE id=1').get();
   const scopeTable=this.#db.prepare("SELECT 1 FROM sqlite_schema WHERE name='mobile_managed_jobs'").get();
   if((previous&&previous.mode!==mode)||(scopeTable&&(!previous||!this.#mayDispatch)))throw Error('Mobile queue mode mismatch');
   if(this.#mayDispatch){
    if(this.#db.prepare('SELECT 1 FROM mobile_requests LIMIT 1').get()||
       (!previous&&this.#db.prepare('SELECT 1 FROM mobile_jobs UNION ALL SELECT 1 FROM mobile_dispatch LIMIT 1').get()))
     throw Error('Separate managed mobile store required');
    this.#db.exec(`CREATE TABLE IF NOT EXISTS mobile_managed_jobs(
     job TEXT PRIMARY KEY,tenant TEXT NOT NULL,user_id TEXT NOT NULL,project TEXT NOT NULL,
     aal2 INTEGER NOT NULL CHECK(aal2=1),session TEXT NOT NULL,expires INTEGER NOT NULL,
     request_id TEXT NOT NULL,binding TEXT NOT NULL,UNIQUE(tenant,user_id,request_id))`);
    if(this.#db.prepare(`SELECT 1 FROM mobile_jobs j LEFT JOIN mobile_managed_jobs m ON m.job=j.id
      WHERE m.job IS NULL LIMIT 1`).get())throw Error('Managed mobile ownership unavailable');
   }
   this.#db.prepare('INSERT OR IGNORE INTO mobile_queue_mode VALUES(1,?)').run(mode);
   this.#db.exec('COMMIT');
  }catch(error){this.#db.exec('ROLLBACK');throw error;}
 }
 #initialize(){
  this.#db.exec(`PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL;
   CREATE TABLE IF NOT EXISTS mobile_jobs(id TEXT PRIMARY KEY,profile TEXT NOT NULL,platform TEXT NOT NULL,state TEXT NOT NULL,host TEXT,token TEXT,result TEXT,created INTEGER NOT NULL);
   CREATE INDEX IF NOT EXISTS mobile_jobs_queue ON mobile_jobs(state,platform,created);
   CREATE TABLE IF NOT EXISTS mobile_dispatch(job TEXT PRIMARY KEY,definition TEXT NOT NULL,deadline INTEGER,device TEXT,fence INTEGER,receipt TEXT);
   CREATE TABLE IF NOT EXISTS mobile_requests(request_id TEXT PRIMARY KEY,job TEXT NOT NULL UNIQUE);
   CREATE INDEX IF NOT EXISTS mobile_dispatch_expiry ON mobile_dispatch(deadline);`);
  this.#mode();
  ensureMobileCancellationReviews(this.#db);
  this.#db.prepare("UPDATE mobile_jobs SET state='BLOCKED',token=NULL,result=? WHERE state='RUNNING'").run(JSON.stringify(summaries.restarted));
  // A removed or retargeted profile must not silently execute queued work.
  for(const row of this.#db.prepare(`SELECT id,profile,platform,definition FROM mobile_jobs
   LEFT JOIN mobile_dispatch ON id=job WHERE state='QUEUED'`).all()){
   const profile=this.#profiles.get(row.profile);
   if(!profile||profile.platform!==row.platform||profile.definition!==row.definition||(this.#mayDispatch&&!this.#scope(row.id)))
    this.#db.prepare("UPDATE mobile_jobs SET state='BLOCKED',result=? WHERE id=?").run(JSON.stringify(summaries.changed),row.id);
  }
 }
 #operator(){
  if(this.#mayDispatch)throw new AccessError(403,'MANAGED_MOBILE_REQUIRED');
 }
 #access(principal,write=false){
  if(!this.#mayDispatch||!valid(principal?.userId)||!valid(principal.tenantId)||principal.local||
     !Array.isArray(principal.projects)||!Array.isArray(principal.permissions))throw new AccessError(403,'ACCESS_DENIED');
  requirePermission(principal,'mobile:read');
  if(!write)return;
  requirePermission(principal,'mobile:submit');
  if(principal.aal2!==true||!validDigest(principal.sessionSha256))throw new AccessError(403,'ACCESS_DENIED');
  if(!Number.isSafeInteger(principal.expiresAt)||principal.expiresAt<=this.#clock())throw new AccessError(401,'UNAUTHORIZED');
 }
 #visible(principal,profile){
  return !!profile&&profile.tenantId===principal.tenantId&&principal.projects.includes(profile.project);
 }
 #scope(jobId){
  if(!valid(jobId))return null;
  const row=this.#db.prepare(`SELECT j.id AS jobId,j.profile AS profileId,j.platform,j.created,d.definition,
    j.result IS NULL AND (j.state='RUNNING' OR (j.state='QUEUED' AND j.host IS NULL AND j.token IS NULL
     AND d.deadline IS NULL AND d.device IS NULL AND d.fence IS NULL AND d.receipt IS NULL)) AS dispatchable,
    m.tenant AS tenantId,m.user_id AS userId,m.project,m.aal2,m.session AS sessionSha256,
    m.expires AS expiresAt,m.request_id AS requestId,m.binding
   FROM mobile_jobs j JOIN mobile_dispatch d ON d.job=j.id JOIN mobile_managed_jobs m ON m.job=j.id
   WHERE j.id=?`).get(jobId);
  const profile=this.#profiles.get(row?.profileId);
  if(!profile||profile.tenantId!==row.tenantId||profile.project!==row.project||
     !valid(row.userId)||row.aal2!==1||!validDigest(row.sessionSha256)||
     !Number.isSafeInteger(row.expiresAt)||row.expiresAt<=row.created||row.binding!==managedDigest(row))return null;
  return row;
 }
 #owned(principal,jobId){
  const scope=this.#scope(jobId);
  return scope&&scope.userId===principal.userId&&this.#visible(principal,this.#profiles.get(scope.profileId));
 }
 #dispatchScope(jobId){
  const row=this.#scope(jobId);
  const profile=this.#profiles.get(row?.profileId);
  return profile&&row.dispatchable===1&&row.expiresAt>this.#clock()&&profile.definition===row.definition&&profile.platform===row.platform?row:null;
 }
 async #authorized(row){
  if(!row)return false;
  const {jobId,tenantId,userId,sessionSha256,expiresAt,project}=row;
  try{
   return await this.#mayDispatch({jobId,tenantId,userId,aal2:true,sessionSha256,expiresAt},project)===true;
  }catch{return false;}
 }
 #deny(jobId,token=null){
  const body=JSON.stringify(summaries.denied);
  this.#db.prepare(`UPDATE mobile_jobs SET state='BLOCKED',token=NULL,result=?
   WHERE id=? AND state=? AND (? IS NULL OR token=?)`).run(body,jobId,token===null?'QUEUED':'RUNNING',token,token);
 }
 #expire(){
  if(this.#mayDispatch)this.#db.prepare(`UPDATE mobile_jobs SET state='BLOCKED',token=NULL,result=?
   WHERE state IN ('QUEUED','RUNNING') AND NOT EXISTS(
    SELECT 1 FROM mobile_managed_jobs WHERE job=id AND expires>?)`)
   .run(JSON.stringify(summaries.expired),this.#clock());
  this.#db.prepare(`UPDATE mobile_jobs SET state='BLOCKED',token=NULL,result=?
   WHERE state='RUNNING' AND EXISTS(SELECT job FROM mobile_dispatch WHERE job=id AND deadline<=?)`)
   .run(JSON.stringify(summaries.timedOut),this.#clock());
 }
 catalog(){this.#operator();return this.#catalog();}
 managedCatalog(principal){
  this.#access(principal);
  return this.#catalog(principal);
 }
 #catalog(principal){
  const profiles=[...this.#profiles].filter(([,profile])=>!principal||this.#visible(principal,profile));
  return {schemaVersion:1,scope:principal?'MANAGED_MOBILE_PROFILES':'OPERATOR_MOBILE_PROFILES',productionReady:false,deploymentAuthorized:false,
   profiles:profiles.map(([profileId,{platform,definition,buildSha256,flowSha256}])=>
    ({profileId,platform,definitionSha256:definition,buildSha256,flowSha256}))
    .sort((a,b)=>a.profileId<b.profileId?-1:a.profileId>b.profileId?1:0)};
 }
 submit(profileId,approval){
  this.#operator();
  return this.#submit(profileId,approval);
 }
 submitManaged(principal,body){
  this.#access(principal,true);
  if(!body||typeof body!=='object'||Array.isArray(body)||Object.keys(body).length!==3||
     !['profileId','definitionSha256','requestId'].every(key=>Object.hasOwn(body,key))||!valid(body.profileId))
   throw new MobileAdmissionError(400,'INVALID_MOBILE_APPROVAL');
  const {profileId,definitionSha256,requestId}=body;
  if(!this.#visible(principal,this.#profiles.get(profileId)))throw new AccessError(403,'ACCESS_DENIED');
  return this.#submit(profileId,{definitionSha256,requestId},principal);
 }
 #submit(profileId,approval,principal){
  if(!this.#profiles.has(profileId))throw Error('Unknown profile');
  const jobId=randomUUID(),{platform,definition}=this.#profiles.get(profileId);
  if(approval!==undefined){
   if(!approval||typeof approval.requestId!=='string'||!/^[a-f0-9]{32}$/.test(approval.requestId)||
      !validDigest(approval.definitionSha256))throw new MobileAdmissionError(400,'INVALID_MOBILE_APPROVAL');
   if(approval.definitionSha256!==definition)throw new MobileAdmissionError(409,'MOBILE_PROFILE_CHANGED');
  }
  this.#db.exec('BEGIN IMMEDIATE');
  try{
   if(principal)this.#access(principal,true);
   if(approval){
    const prior=principal?this.#db.prepare(
     'SELECT job FROM mobile_managed_jobs WHERE tenant=? AND user_id=? AND request_id=?'
    ).get(principal.tenantId,principal.userId,approval.requestId):
     this.#db.prepare('SELECT job FROM mobile_requests WHERE request_id=?').get(approval.requestId);
    if(prior){
     const previous=principal?this.getManaged(principal,prior.job):this.#get(prior.job);
     if(!previous||previous.profileId!==profileId||previous.definitionSha256!==definition||previous.platform!==platform)
      throw new MobileAdmissionError(409,'MOBILE_REQUEST_CONFLICT');
     this.#db.exec('COMMIT');
     return previous;
    }
   }
   this.#expire();
   if(this.#db.prepare("SELECT COUNT(*) AS n FROM mobile_jobs WHERE state IN ('QUEUED','RUNNING')").get().n>=100)
    throw new MobileAdmissionError(429,'MOBILE_QUEUE_FULL');
   // A new request from another subject or project consumes the same
   // tenant allowance. Exact retries above never reserve a second slot.
   if(principal&&this.#db.prepare(`SELECT COUNT(*) AS n FROM mobile_jobs j
     JOIN mobile_managed_jobs m ON m.job=j.id
     WHERE j.state IN ('QUEUED','RUNNING') AND m.tenant=?`).get(principal.tenantId).n>=this.#tenantLimit)
    throw new MobileAdmissionError(429,'MOBILE_TENANT_LIMIT');
   const created=this.#clock();
   this.#db.prepare("INSERT INTO mobile_jobs(id,profile,platform,state,created) VALUES (?,?,?,'QUEUED',?)").run(jobId,profileId,platform,created);
   this.#db.prepare('INSERT INTO mobile_dispatch(job,definition) VALUES (?,?)').run(jobId,definition);
   if(principal){
    const {tenantId,userId,sessionSha256,expiresAt}=principal;
    if(expiresAt<=created)throw new AccessError(401,'UNAUTHORIZED');
    const {project}=this.#profiles.get(profileId),{requestId}=approval;
    const binding=managedDigest({jobId,tenantId,userId,project,aal2:1,sessionSha256,expiresAt,requestId,
     profileId,platform,definition,created});
    this.#db.prepare('INSERT INTO mobile_managed_jobs VALUES(?,?,?,?,1,?,?,?,?)')
     .run(jobId,tenantId,userId,project,sessionSha256,expiresAt,requestId,binding);
   }else if(approval)this.#db.prepare('INSERT INTO mobile_requests(request_id,job) VALUES (?,?)').run(approval.requestId,jobId);
   this.#db.exec('COMMIT');
   return {jobId,profileId,platform,state:'QUEUED',...(approval?{definitionSha256:definition,result:null}:{})};
  }catch(e){this.#db.exec('ROLLBACK');throw e;}
 }
 cancel(jobId){this.#operator();return this.#cancel(jobId);}
 cancelManaged(principal,jobId){
  this.#access(principal,true);
  return this.#owned(principal,jobId)?this.#cancel(jobId):null;
 }
 #cancel(jobId){
  if(!valid(jobId))return null;
  this.#expire();
  this.#db.prepare(`UPDATE mobile_jobs SET token=NULL,
   result=CASE state WHEN 'QUEUED' THEN ? ELSE ? END,
   state=CASE state WHEN 'QUEUED' THEN 'CANCELLED' ELSE 'CANCEL_REQUESTED' END
   WHERE id=? AND state IN ('QUEUED','RUNNING')`).run(
    JSON.stringify(summaries.cancelled),
    JSON.stringify(summaries.stopping),jobId);
  return this.#get(jobId);
 }
 claim(worker){this.#operator();return this.#claim(worker);}
 async poll({host,platform},{accepting=()=>true,available=()=>true}={}){
  if(!valid(host)||!['android','ios'].includes(platform))throw Error('Invalid worker');
  if(this.#closed||accepting()!==true||available()!==true)return null;
  if(!this.#mayDispatch)return this.claim({host,platform});
  this.#expire();
  // Never hold the SQLite writer across an Identity lookup. Reserve only
  // the exact candidate we checked, even if cancellation advances the queue.
  const candidate=this.#db.prepare(`SELECT id FROM mobile_jobs WHERE state='QUEUED' AND platform=?
    AND NOT EXISTS(SELECT 1 FROM mobile_jobs JOIN mobile_dispatch ON job=id
      WHERE host=? AND platform=? AND state='RUNNING' AND device IS NULL)
    ORDER BY created,id LIMIT 1`).get(platform,host,platform);
  if(!candidate)return null;
  const scope=this.#dispatchScope(candidate.id);
  const permitted=await this.#authorized(scope);
  // Shutdown can itself interrupt grant loading. Preserve the queued
  // intent in that case. A genuine policy denial still blocks the job.
  if(this.#closed||accepting()!==true)return null;
  if(!permitted){this.#deny(candidate.id);return null;}
  if(available()!==true)return null;
  return this.#claim({host,platform},scope);
 }
 #claim({host,platform},scope){
  if(!valid(host)||!['android','ios'].includes(platform))throw Error('Invalid worker');
  this.#expire();
  const token=randomUUID();
  this.#db.exec('BEGIN IMMEDIATE');
  try{
   if(scope&&this.#dispatchScope(scope.jobId)?.binding!==scope.binding){
    this.#deny(scope.jobId);
    this.#db.exec('COMMIT');
    return null;
   }
   // Reserve only one outstanding allocation per host/platform. A poll
   // racing the previous claim cannot consume the rest of the queue.
   const row=this.#db.prepare(`UPDATE mobile_jobs SET state='RUNNING',host=?,token=?
    WHERE id=(SELECT id FROM mobile_jobs WHERE state='QUEUED' AND platform=? ORDER BY created,id LIMIT 1)
    AND (? IS NULL OR id=?)
    AND NOT EXISTS(SELECT 1 FROM mobile_jobs JOIN mobile_dispatch ON job=id
      WHERE host=? AND platform=? AND state='RUNNING' AND device IS NULL)
    RETURNING id,profile,platform`).get(host,token,platform,scope?.jobId??null,scope?.jobId??null,host,platform);
   if(row)this.#db.prepare('UPDATE mobile_dispatch SET deadline=? WHERE job=?').run(this.#clock()+30000,row.id);
   this.#db.exec('COMMIT');
   return row?{jobId:row.id,profileId:row.profile,platform:row.platform,host,token}:null;
  }catch(e){this.#db.exec('ROLLBACK');throw e;}
 }
 #running({jobId,host,token}){
  if(!valid(jobId)||!valid(host)||!valid(token))return null;
  this.#expire();
  if(this.#mayDispatch&&!this.#dispatchScope(jobId))return null;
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
 async allocate(job,rack,allowed,accepting=()=>true){
  if(this.#closed||accepting()!==true)return null;
  const row=this.#running(job);
  if(!row||row.platform!==job.platform||row.device!==null)return null;
  const scope=this.#mayDispatch?this.#dispatchScope(job.jobId):null;
  if(this.#mayDispatch&&!scope)return null;
  const lease=rack.claim({...job,ttlMs:300000,allowed});
  if(!lease)return null;
  try{
   const bound=this.#db.prepare('UPDATE mobile_dispatch SET device=?,fence=? WHERE job=? AND device IS NULL')
    .run(lease.deviceId,lease.fence,job.jobId);
   if(bound.changes!==1)throw Error('Mobile lease binding unavailable');
   const {buildSha256,flowSha256}=this.#profiles.get(row.profile);
   const expected={challengeId:job.jobId,deviceId:signedDevice(row.platform,lease.deviceId),buildSha256,flowSha256};
   const challenge=await this.#issueChallenge({...expected});
   if(Object.keys(expected).some(key=>challenge?.[key]!==expected[key])||this.#closed||
      accepting()!==true||!this.#running(job))throw Error('Dispatch no longer authorized');
   if(scope&&(!await this.#authorized(scope)||this.#closed||accepting()!==true||
      this.#dispatchScope(job.jobId)?.binding!==scope.binding))throw Error('Dispatch no longer authorized');
   const current=this.#running(job);
   if(!current||current.device!==lease.deviceId||current.fence!==lease.fence||
      !rack.active(job,lease.deviceId,lease.fence))throw Error('Dispatch no longer authorized');
   return {...lease,challenge:expected};
  }catch{
   rack.finish({...lease,cleanupVerified:false});
   if(scope&&!this.#closed)this.#deny(job.jobId,job.token);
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
  const body=reviewed?outcome(state,null):summaries.incomplete;
  return this.#db.prepare("UPDATE mobile_jobs SET state=?,result=?,token=NULL WHERE id=? AND host=? AND token=? AND state='RUNNING'").run(state,JSON.stringify(body),jobId,host,token).changes===1;
 }
 get(jobId){this.#operator();return this.#get(jobId);}
 getManaged(principal,jobId){
  this.#access(principal);
  return this.#owned(principal,jobId)?this.#get(jobId):null;
 }
 recentManaged(principal,definitionSha256){
  this.#access(principal,true);
  if(!validDigest(definitionSha256))return null;
  const entry=[...this.#profiles].find(([,profile])=>
   profile.definition===definitionSha256&&this.#visible(principal,profile));
  if(!entry)return null;
  const [profileId]=entry;
  this.#expire();
  const rows=this.#db.prepare(`SELECT j.id FROM mobile_managed_jobs m
   JOIN mobile_jobs j ON j.id=m.job JOIN mobile_dispatch d ON d.job=j.id
   WHERE m.tenant=? AND m.user_id=? AND m.project=? AND j.profile=? AND d.definition=?
   ORDER BY j.created DESC, j.rowid DESC LIMIT 10`)
   .all(principal.tenantId,principal.userId,entry[1].project,profileId,definitionSha256);
  // Reuse the stored binding and receipt checks for each individual job.
  // Withhold a damaged list rather than leaking an untrusted identifier.
  const jobs=rows.map(({id})=>{
   if(!this.#owned(principal,id))throw Error('Mobile history binding unavailable');
   return this.#get(id,false);
  });
  return {schemaVersion:1,scope:'MANAGED_MOBILE_RECENT',productionReady:false,
   deploymentAuthorized:false,profileId,definitionSha256,jobs};
 }
 #get(jobId,expire=true){
  if(!valid(jobId))return null;
  if(expire)this.#expire();
  const r=this.#db.prepare(`SELECT id,profile,platform,state,result,definition,device,receipt
   FROM mobile_jobs LEFT JOIN mobile_dispatch ON id=job WHERE id=?`).get(jobId);
  if(!r)return null;
  const job={jobId:r.id,profileId:r.profile,platform:r.platform,definitionSha256:r.definition};
  if(r.state===cancellationReviewed.status){
   if(!readMobileCancellationReview(this.#db,jobId))return {...job,state:'BLOCKED',result:{...summaries.incomplete}};
   return {...job,state:r.state,result:{...cancellationReviewed}};
  }
  if(r.state==='REVIEWED'){
   if(!this.#hasReceipt(jobId,r))
    return {...job,state:'BLOCKED',result:outcome('BLOCKED','Independent receipt unavailable or inconsistent')};
   return {...job,state:'REVIEWED',result:outcome('REVIEWED',null)};
  }
  if(this.#mayDispatch){
   if((r.state==='QUEUED'||r.state==='RUNNING')&&r.result===null)return {...job,state:r.state,result:null};
   const summary=storedSummaries.get(r.result);
   if(!summary||summary.status!==r.state)return {...job,state:'BLOCKED',result:{...summaries.incomplete}};
   return {...job,state:r.state,result:{...summary}};
  }
  return {...job,state:r.state,result:r.result?JSON.parse(r.result):null};
 }
 close(){this.#closed=true;this.#db.close();this.#release();}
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
