import {DatabaseSync} from 'node:sqlite';
import {isAbsolute} from 'node:path';
import {randomUUID,createHash} from 'node:crypto';
import {AccessError} from './api-access.js';
import {ExecutionCredits,assertCreditHolds} from './execution-credits.js';
import {AccountDeletionRequests} from './account-deletion-requests.js';
const id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const sha=/^[a-f0-9]{64}$/;
const intentDigest=scope=>createHash('sha256').update('testlab-metered-admission-v1\0'+JSON.stringify(scope)).digest('hex');
const resourceKinds=new Set(['run','mobile','execution']);
const validResourceScope=(kind,resourceId,tenant)=>resourceKinds.has(kind)&&[resourceId,tenant].every(value=>typeof value==='string'&&id.test(value));
const sandboxTables=['api_provider_sandbox_enrollment','api_provider_sandbox_transactions','api_provider_sandbox_events'];
const sandboxOrigin=tenant=>typeof tenant==='string'&&tenant.startsWith('sandbox:');
function assertOrdinaryProviderStore(db,checkRestoredTenant=false){
 const has=name=>Boolean(db.prepare("SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?").get(name));
 if(db.prepare('PRAGMA application_id').get().application_id===0x544c5350||sandboxTables.some(has)||(checkRestoredTenant&&['api_credit_accounts','api_credit_events','api_credit_jobs'].some(table=>has(table)&&db.prepare("SELECT 1 FROM "+table+" WHERE substr(tenant,1,8)='sandbox:' LIMIT 1").get())))throw Error('Dedicated provider sandbox cannot be opened as an API ledger');
}
function assertOrdinaryTenant(tenant){if(sandboxOrigin(tenant))throw Error('Reserved disposable provider sandbox tenant');}

function preparedScope(db,jobId,profileId,definitionSha256){
  const row=db.prepare(`
   SELECT j.job_id AS runId,j.reservation_id AS reservationId,j.expires AS expiresAt,j.created,
          o.tenant,c.request_id AS requestId,c.project,c.revision AS revisionSha256,c.reserved,
          a.user_id AS userId,a.aal2,s.digest AS sessionSha256,r.bytes
   FROM api_execution_jobs j
   JOIN api_ownership o ON o.id=j.job_id AND o.kind='execution'
   JOIN api_credit_jobs c ON c.job_id=j.job_id AND c.tenant=o.tenant AND c.state='HELD'
   JOIN api_credit_accounts ledger ON ledger.tenant=o.tenant AND ledger.held>=c.reserved AND ledger.balance>=ledger.held
   JOIN api_execution_authority a ON a.job_id=j.job_id
   JOIN api_run_reservations r ON r.id=j.reservation_id AND r.tenant=o.tenant AND r.state='RESERVED'
   LEFT JOIN api_execution_session s ON s.job_id=j.job_id
   WHERE j.job_id=? AND j.state='PREPARED' AND c.consumed=0 AND c.refunded=0`).get(jobId);
  if(!row)throw Error('Prepared admission unavailable');
  assertCreditHolds(db,row.tenant);
  const profileBinding=db.prepare('SELECT profile,definition FROM api_credit_profile_bindings WHERE job_id=?').get(jobId);
  if(profileBinding&&(profileBinding.profile!==profileId||profileBinding.definition!==definitionSha256))throw Error('Prepared admission profile mismatch');
  return {...row,profileId,definitionSha256};
}
export function readPreparedExecution(db,jobId){
  const outbox=db.prepare('SELECT profile,definition,digest FROM api_execution_outbox WHERE job_id=?').get(jobId);
  if(!outbox)throw Error('Prepared admission unavailable');
  const scope=preparedScope(db,jobId,outbox.profile,outbox.definition);
  if(intentDigest(scope)!==outbox.digest)throw Error('Prepared admission changed');
  return scope;
}

// A single durable tenant counter enforces the original 60/minute ceiling.
// On managed racks, ordinary polling must leave room for cancellation and
// local session revocation. No client input can increase the total budget.
export function managedRackRequestLimit(method,path){
 if(method==='POST'){
  if(path==='/identity/session/revoke')return 60;
  if(/^\/(managed-mobile-jobs|execution-jobs|account\/deletion-request)\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\/cancel$/.test(path))return 58;
 }
 return 48;
}

// One API coordinator owns durable admission, ownership and usage accounting.
export class ApiResources {
 #db; #credits; #creditMode=false;
 #accountDeletion;
 constructor(path){
  if(typeof path!=='string'||!isAbsolute(path))throw Error('Absolute persistent API database required');
  this.#db=new DatabaseSync(path);
  // Dedicated offline provider sandboxes must never be opened as ordinary
  // API ledgers. Check the schema before changing journal mode or creating
  // tables. The reserved synthetic prefix also catches stripped markers.
  try{assertOrdinaryProviderStore(this.#db,true);}catch(e){this.#db.close();throw e;}
  this.#db.exec(`PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
   CREATE TABLE IF NOT EXISTS api_ownership(kind TEXT NOT NULL,id TEXT NOT NULL,tenant TEXT NOT NULL,PRIMARY KEY(kind,id));
   CREATE INDEX IF NOT EXISTS api_owned_by_tenant ON api_ownership(tenant,kind);
   CREATE TABLE IF NOT EXISTS api_limits(tenant TEXT PRIMARY KEY,window INTEGER NOT NULL,count INTEGER NOT NULL);
   CREATE TABLE IF NOT EXISTS api_run_days(tenant TEXT PRIMARY KEY,day INTEGER NOT NULL,attempts INTEGER NOT NULL);
   CREATE TABLE IF NOT EXISTS api_run_reservations(id TEXT PRIMARY KEY,tenant TEXT NOT NULL,state TEXT NOT NULL,bytes INTEGER NOT NULL);
   CREATE INDEX IF NOT EXISTS api_run_tenant ON api_run_reservations(tenant);`);
  this.#db.exec(`CREATE TABLE IF NOT EXISTS api_execution_jobs(job_id TEXT PRIMARY KEY,reservation_id TEXT NOT NULL UNIQUE,expires INTEGER NOT NULL,state TEXT NOT NULL DEFAULT 'PENDING',created INTEGER NOT NULL);`);
  this.#db.exec(`
   CREATE TABLE IF NOT EXISTS api_grant_revision(id INTEGER PRIMARY KEY CHECK(id=1),generation INTEGER NOT NULL,digest TEXT NOT NULL);
   CREATE TABLE IF NOT EXISTS api_execution_outbox(
    job_id TEXT PRIMARY KEY,profile TEXT NOT NULL,definition TEXT NOT NULL,digest TEXT NOT NULL);
   CREATE TABLE IF NOT EXISTS api_execution_authority(job_id TEXT PRIMARY KEY,user_id TEXT NOT NULL,aal2 INTEGER NOT NULL);
   CREATE TABLE IF NOT EXISTS api_session_mode(id INTEGER PRIMARY KEY CHECK(id=1));
   CREATE TABLE IF NOT EXISTS api_revoked_sessions(digest TEXT PRIMARY KEY,revoked INTEGER NOT NULL);
   CREATE TABLE IF NOT EXISTS api_execution_session(job_id TEXT PRIMARY KEY,digest TEXT NOT NULL);
  `);
  this.#credits=new ExecutionCredits(this.#db);
  this.#accountDeletion=new AccountDeletionRequests(this.#db);
  this.#db.exec(`CREATE TABLE IF NOT EXISTS api_account_deletion_bindings(
    request_id TEXT PRIMARY KEY, tenant TEXT NOT NULL, subject TEXT NOT NULL,
    inventory_sha256 TEXT NOT NULL, summary TEXT NOT NULL, bound INTEGER NOT NULL,
    deletion_authorized INTEGER NOT NULL CHECK(deletion_authorized=0),
    erasure_executed INTEGER NOT NULL CHECK(erasure_executed=0));
   CREATE TABLE IF NOT EXISTS api_account_deletion_inventory_reviews(
     request_id TEXT PRIMARY KEY REFERENCES api_account_deletion_bindings(request_id),
     digest TEXT NOT NULL);`);
 }
 getAccountDeletion(principal) { return this.#accountDeletion.latest(principal); }
 requestAccountDeletion(principal, requestId) {
  return this.#transaction(()=>this.#accountDeletion.request(principal,requestId));
 }
 cancelAccountDeletion(principal, requestId) { return this.#accountDeletion.cancel(principal,requestId); }
 recordDeletionInventoryBinding(principal, {requestId, inventorySha256, summary, reviewSha256}={}) {
  return this.#transaction(()=>{
   const request=this.#accountDeletion.latest(principal);
   if(!request||request.status!=='REQUESTED'||request.id!==requestId)throw Error('Open deletion request required');
   if(typeof inventorySha256!=='string'||!sha.test(inventorySha256)||!summary||typeof summary!=='object'||Array.isArray(summary))throw Error('Inactive retention inventory required');
   const encoded=JSON.stringify(summary);
   if(Buffer.byteLength(encoded)>8192)throw Error('Inactive retention inventory required');
   const existing=this.#db.prepare('SELECT inventory_sha256,summary,bound FROM api_account_deletion_bindings WHERE request_id=? AND tenant=? AND subject=?').get(requestId,principal.tenantId,principal.userId);
   if(existing&&existing.inventory_sha256!==inventorySha256)throw Error('Deletion request is already bound to another inventory');
   const boundAt=existing?.bound??Date.now();
   if(!existing)this.#db.prepare('INSERT INTO api_account_deletion_bindings VALUES (?,?,?,?,?,?,0,0)')
    .run(requestId,principal.tenantId,principal.userId,inventorySha256,encoded,boundAt);
   if(reviewSha256!==undefined){
    if(typeof reviewSha256!=='string'||!sha.test(reviewSha256))throw Error('Invalid retention review digest');
    this.#db.prepare('INSERT OR IGNORE INTO api_account_deletion_inventory_reviews VALUES (?,?)')
     .run(requestId,reviewSha256);
   }
   const review=this.#db.prepare('SELECT digest FROM api_account_deletion_inventory_reviews WHERE request_id=?').get(requestId);
   if(reviewSha256!==undefined&&review?.digest!==reviewSha256)throw Error('Retention inventory already has another review');
   return {requestId,inventorySha256,summary:JSON.parse(existing?.summary??encoded),boundAt,
    ...(review?{reviewSha256:review.digest}:{}),deletionAuthorized:false,erasureExecuted:false};
  });
 }
 configureExecutionCredits(enabled) {
  this.#transaction(()=>this.#credits.configureMode(enabled));
  this.#creditMode=enabled;
 }
 applyExecutionCreditEvent(event) {
  if(!this.#creditMode)throw Error('Execution credits are disabled');
  assertOrdinaryTenant(event?.tenant);
  return this.#transaction(()=>this.#credits.apply(event));
 }
 executionCreditUsage(tenant,now=Date.now(),before) {
  assertOrdinaryProviderStore(this.#db);assertOrdinaryTenant(tenant);return this.#credits.usage(tenant,now,before);
 }
 findCreditExecution(tenant,request) { return this.#credits.find(tenant,request); }
 hasExecutionEntitlement(tenant,now,request) { return this.#credits.mayStart(tenant,now,request); }
 #transaction(operation) {
  this.#db.exec('BEGIN IMMEDIATE');
  try {
   assertOrdinaryProviderStore(this.#db);
   const value=operation();
   this.#db.exec('COMMIT');
   return value;
  } catch(error) { this.#db.exec('ROLLBACK');throw error; }
 }
 configureSessionRevocation(enabled) {
  if(enabled)this.#db.prepare('INSERT OR IGNORE INTO api_session_mode VALUES(1)').run();
  else if(this.#db.prepare('SELECT 1 FROM api_session_mode WHERE id=1').get())throw Error('Identity session revocation required for this database');
 }
 revokeSession(digest,now=Date.now()) {
  if(typeof digest!=='string'||!sha.test(digest)||!Number.isSafeInteger(now)||now<0)throw Error('Invalid authenticated session identity');
  this.#db.prepare('INSERT OR IGNORE INTO api_revoked_sessions VALUES(?,?)').run(digest,now);
 }
 hasActiveSession(digest) {
  return typeof digest==='string'&&sha.test(digest)&&
   !this.#db.prepare('SELECT 1 FROM api_revoked_sessions WHERE digest=?').get(digest);
 }
 assertGrantSource(managed) {
  if (!managed && this.#db.prepare('SELECT 1 FROM api_grant_revision WHERE id=1').get()) {
   throw Error('Managed Identity grants required for this API database');
  }
 }
 pinGrantRevision(generation,digest) {
  if (!Number.isSafeInteger(generation) || generation < 1 || !/^[a-f0-9]{64}$/.test(digest ?? '')) {
   throw Error('Invalid grant revision');
  }
  this.#db.prepare(`INSERT INTO api_grant_revision VALUES(1,?,?)
   ON CONFLICT(id) DO UPDATE SET generation=excluded.generation,digest=excluded.digest
   WHERE excluded.generation>api_grant_revision.generation`).run(generation,digest);
  const current = this.#db.prepare('SELECT generation,digest FROM api_grant_revision WHERE id=1').get();
  if (current.generation!==generation || current.digest!==digest) throw Error('Grant revision rollback or conflict');
 }
 bind(kind,resourceId,tenant){
  if(!validResourceScope(kind,resourceId,tenant))throw Error('Invalid resource owner');
  this.#db.prepare('INSERT OR IGNORE INTO api_ownership VALUES (?,?,?)').run(kind,resourceId,tenant);
  if(!this.owns(kind,resourceId,tenant))throw Error('Resource already owned');
 }
 owns(kind,resourceId,tenant){
  if(!validResourceScope(kind,resourceId,tenant))return false;
  return this.#db.prepare('SELECT tenant FROM api_ownership WHERE kind=? AND id=?').get(kind,resourceId)?.tenant===tenant;
 }
 bindExecution({jobId,reservationId,tenant,expiresAt,authority,credit,createJobId,preparation}){
  const prepared=preparation!==undefined;
  if(prepared&&(!this.#creditMode||!credit||!preparation||typeof jobId!=='string'||
     !/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(jobId)||
     !validResourceScope('execution',preparation.profileId,tenant)||
     typeof preparation.definitionSha256!=='string'||!sha.test(preparation.definitionSha256)||
     preparation.revisionSha256!==credit.revision||preparation.runId!==jobId))
   throw Error('Invalid prepared admission');
  if(credit&&(credit.profileId!==undefined||credit.definitionSha256!==undefined)&&(!prepared||credit.profileId!==preparation.profileId||credit.definitionSha256!==preparation.definitionSha256))throw Error('Invalid prepared admission profile');
  const deferred=createJobId!==undefined;
  const validJob=deferred
   ? typeof createJobId==='function'&&jobId===undefined&&reservationId===undefined
   : typeof jobId==='string'&&id.test(jobId);
  const validReservation=this.#creditMode
   ? reservationId===undefined&&credit&&authority
   : credit===undefined&&(deferred||typeof reservationId==='string'&&id.test(reservationId));
  if(typeof tenant!=='string'||!id.test(tenant)||!Number.isSafeInteger(expiresAt)||
     !validJob||!validReservation)throw Error('Invalid execution admission');
  if (authority !== undefined && (authority?.tenantId!==tenant || typeof authority.userId!=='string' || !id.test(authority.userId) ||
      typeof authority.aal2!=='boolean' ||
      (authority.sessionSha256!==undefined&&(typeof authority.sessionSha256!=='string'||!sha.test(authority.sessionSha256))))) throw Error('Invalid execution authorization');
  return this.#transaction(()=>{
   // Check time after acquiring the SQLite writer lock. The journal has a
   // separate database, so perform all policy checks before creating its row.
   const now=Date.now();
   if(expiresAt<=now||expiresAt>now+300000)throw Error('Invalid execution admission');
   const allocate=()=>{
    if(this.#db.prepare("SELECT COUNT(*) AS n FROM api_execution_jobs WHERE state IN ('PENDING','PREPARED')").get().n>=100)throw new AccessError(429,'QUEUE_BUDGET');
    if(credit||deferred)reservationId=this.#reserveRun(tenant,{now});
    if(this.#db.prepare("SELECT tenant FROM api_run_reservations WHERE id=? AND state='RESERVED'").get(reservationId)?.tenant!==tenant)throw Error('Execution reservation unavailable');
    if(deferred){
     jobId=createJobId();
     if(typeof jobId!=='string'||!id.test(jobId))throw Error('Invalid execution job identity');
    }
    return jobId;
   };
   if(credit){
    const prior=this.#credits.reserve(tenant,allocate,credit,now);
    if(prior)return prior;
   }else allocate();
   this.bind('execution',jobId,tenant);
   this.#db.prepare('INSERT INTO api_execution_jobs(job_id,reservation_id,expires,created,state) VALUES (?,?,?,?,?)')
    .run(jobId,reservationId,expiresAt,now,prepared?'PREPARED':'PENDING');
   if (authority) this.#db.prepare('INSERT INTO api_execution_authority VALUES(?,?,?)')
    .run(jobId,authority.userId,Number(authority.aal2));
   if(authority?.sessionSha256)this.#db.prepare('INSERT INTO api_execution_session VALUES(?,?)').run(jobId,authority.sessionSha256);
   if(prepared){
    const {profileId,definitionSha256}=preparation;
    const scope=preparedScope(this.#db,jobId,profileId,definitionSha256);
    this.#db.prepare('INSERT INTO api_execution_outbox VALUES(?,?,?,?)')
     .run(jobId,profileId,definitionSha256,intentDigest(scope));
   }
   return jobId;
  });
 }
 recentExecutionIds(tenant) {
  if(typeof tenant!=='string'||!id.test(tenant))throw new AccessError(403,'ACCESS_DENIED');
  // Limit the indexed tenant scan before consulting the journal or grants.
  // Ownership insertion order is only a recent window, never a durable cursor.
  return this.#db.prepare(`SELECT recent.id FROM (
    SELECT id,rowid AS sequence FROM api_ownership
    WHERE tenant=? AND kind='execution' ORDER BY rowid DESC LIMIT 50
   ) recent JOIN api_execution_jobs j ON j.job_id=recent.id
   WHERE j.state IN ('PENDING','COMPLETE','BLOCKED','NEEDS_RECONCILIATION') ORDER BY recent.sequence DESC`).all(tenant).map(row=>row.id);
 }
 // PREPARED is owner-bound and counted against all limits, but cannot
 // dispatch or settle. Rebuild the scope under the writer lock before use.
 preparedExecutions(){
  if(this.#db.prepare(`SELECT 1 FROM api_execution_outbox b LEFT JOIN api_execution_jobs j ON j.job_id=b.job_id
    WHERE j.state IS NOT 'PREPARED' LIMIT 1`).get())throw Error('Prepared admission state mismatch');
  return this.#db.prepare("SELECT job_id AS jobId FROM api_execution_jobs WHERE state='PREPARED' ORDER BY created,job_id LIMIT 100").all();
 }
 publishPrepared(jobId,materialize){
  if(!this.#creditMode)throw Error('Prepared admission unavailable');
  return this.#transaction(()=>{
   const scope=readPreparedExecution(this.#db,jobId);
   const job=materialize({...scope});
   const cancelled=job?.state==='BLOCKED'&&job.result?.reason==='CANCELLED_BEFORE_EXECUTION'&&
    job.result.executionStarted===false;
   const queued=job?.state==='QUEUED'&&job.result===null;
   if(!job?.integrity||(!queued&&!cancelled)||job.runId!==jobId||
      job.profileId!==scope.profileId||job.definitionSha256!==scope.definitionSha256||
      job.revisionSha256!==scope.revisionSha256)throw Error('Prepared execution mismatch');
   this.#db.prepare("UPDATE api_execution_jobs SET state=? WHERE job_id=? AND state='PREPARED'")
    .run(cancelled?'BLOCKED':'PENDING',jobId);
   if(cancelled){
    this.#credits.finish(jobId);
    this.#db.prepare("DELETE FROM api_run_reservations WHERE id=? AND state='RESERVED'").run(scope.reservationId);
   }
   this.#db.prepare('DELETE FROM api_execution_outbox WHERE job_id=?').run(jobId);
   return job;
  });
 }
 // Compensation is only for a synchronous new allocation failure. Never
 // infer non-execution from missing worker evidence or a restored journal.
 rollbackPrepared(jobId,confirmAbsent){
  if(!this.#creditMode)throw Error('Prepared admission unavailable');
  this.#transaction(()=>{
   const {tenant,reservationId,created}=readPreparedExecution(this.#db,jobId);
   if(confirmAbsent(jobId)!==true)throw Error('Prepared execution not confirmed absent');
   this.#credits.finish(jobId);
   this.#db.prepare('DELETE FROM api_credit_profile_bindings WHERE job_id=?').run(jobId);
   this.#db.prepare("DELETE FROM api_credit_jobs WHERE job_id=? AND state='RELEASED'").run(jobId);
   this.#db.prepare("DELETE FROM api_ownership WHERE id=? AND kind='execution' AND tenant=?").run(jobId,tenant);
   for(const table of ['api_execution_outbox','api_execution_session','api_execution_authority','api_execution_jobs'])
    this.#db.prepare('DELETE FROM '+table+' WHERE job_id=?').run(jobId);
   this.#db.prepare("DELETE FROM api_run_reservations WHERE id=? AND state='RESERVED'").run(reservationId);
   const day=Math.floor(created/86400000);
   this.#db.prepare('UPDATE api_run_days SET attempts=attempts-1 WHERE tenant=? AND day=? AND attempts>0').run(tenant,day);
   this.#db.prepare('DELETE FROM api_run_days WHERE tenant=? AND day=? AND attempts=0').run(tenant,day);
  });
 }
 executionJob(jobId){return this.#db.prepare('SELECT job_id AS jobId,reservation_id AS reservationId,expires AS expiresAt,state FROM api_execution_jobs WHERE job_id=?').get(jobId)??null;}
 pendingExecutions(){return this.#db.prepare("SELECT job_id AS jobId,reservation_id AS reservationId,expires AS expiresAt FROM api_execution_jobs WHERE state='PENDING' ORDER BY created,job_id LIMIT 100").all();}
 executionAuthority(jobId) {
  const row = this.#db.prepare(`SELECT a.user_id AS userId,a.aal2,o.tenant AS tenantId,s.digest AS sessionSha256
   FROM api_execution_authority a JOIN api_ownership o ON o.kind='execution' AND o.id=a.job_id
   LEFT JOIN api_execution_session s ON s.job_id=a.job_id
   WHERE a.job_id=?`).get(jobId);
  if(!row)return null;
  const {sessionSha256,...principal}=row;
  return {...principal,aal2:row.aal2===1,...(sessionSha256?{sessionSha256}:{})};
 }
 hasUnconfirmedExecution(){return !!this.#db.prepare("SELECT 1 FROM api_execution_jobs WHERE state='NEEDS_RECONCILIATION' LIMIT 1").get();}
 nextReconciliation(after){
  const candidates=`SELECT job_id AS jobId,reservation_id AS reservationId,created FROM api_execution_jobs
   WHERE state='NEEDS_RECONCILIATION'`;
  const order=' ORDER BY created,job_id LIMIT 1';
  if(after){
   const next=this.#db.prepare(candidates+' AND (created,job_id)>(?,?)'+order).get(after.created,after.jobId);
   if(next)return next;
  }
  return this.#db.prepare(candidates+order).get()??null;
 }
 blockExecution(jobId,{unconfirmed=false}={}){
  return this.#transaction(()=>{
   const job=this.executionJob(jobId);
   if(job?.state!=='PENDING')return;
   this.#db.prepare('UPDATE api_execution_jobs SET state=? WHERE job_id=?')
    .run(unconfirmed?'NEEDS_RECONCILIATION':'BLOCKED',jobId);
   if(this.#creditMode){
    const reservation=this.#db.prepare("SELECT tenant FROM api_run_reservations WHERE id=? AND state='RESERVED'").get(job.reservationId);
    if(!reservation||!this.owns('execution',jobId,reservation.tenant))throw Error('Execution reservation unavailable');
    this.#credits.finish(jobId,{unconfirmed,expectedTenant:reservation.tenant});
   }
   if(this.#creditMode&&!unconfirmed)this.#db.prepare(
    "DELETE FROM api_run_reservations WHERE id=? AND state='RESERVED'"
   ).run(job.reservationId);
  });
 }
 admit(tenant,{now=Date.now(),limit=60,windowMs=60000}={}){
  if(typeof tenant!=='string'||!id.test(tenant)||!Number.isSafeInteger(now)||now<0||!Number.isInteger(limit)||limit<1||limit>10000||!Number.isInteger(windowMs)||windowMs<1000||windowMs>3600000)throw Error('Invalid admission policy');
  const window=Math.floor(now/windowMs);
  const row=this.#db.prepare(`INSERT INTO api_limits VALUES (?,?,1) ON CONFLICT(tenant) DO UPDATE SET window=excluded.window,count=CASE WHEN api_limits.window=excluded.window THEN api_limits.count+1 ELSE 1 END WHERE api_limits.window<>excluded.window OR api_limits.count<? RETURNING count`).get(tenant,window,limit);
  if(!row)throw new AccessError(429,'REQUEST_LIMIT');
 }
 reserveRun(tenant,{now=Date.now(),attemptsPerDay=20,maxReports=100,maxBytes=128*1024*1024,reserveBytes=4*1024*1024}={}){
  if(typeof tenant!=='string'||!id.test(tenant)||![now,attemptsPerDay,maxReports,maxBytes,reserveBytes].every(Number.isSafeInteger)||now<0||attemptsPerDay<1||attemptsPerDay>10000||maxReports<1||maxReports>100000||reserveBytes<1||reserveBytes>maxBytes||maxBytes>1024*1024*1024)throw Error('Invalid run budget');
  return this.#transaction(()=>this.#reserveRun(tenant,{now,attemptsPerDay,maxReports,maxBytes,reserveBytes}));
 }
 #reserveRun(tenant,{now,attemptsPerDay=20,maxReports=100,maxBytes=128*1024*1024,reserveBytes=4*1024*1024}){
   const day=Math.floor(now/86400000);
   const usage=this.#db.prepare('SELECT COUNT(*) AS reports,COALESCE(SUM(bytes),0) AS bytes FROM api_run_reservations WHERE tenant=?').get(tenant);
   if(usage.reports>=maxReports||usage.bytes>maxBytes-reserveBytes)throw new AccessError(429,'STORAGE_BUDGET');
   const admitted=this.#db.prepare(`INSERT INTO api_run_days VALUES (?,?,1) ON CONFLICT(tenant) DO UPDATE SET day=excluded.day,attempts=CASE WHEN api_run_days.day=excluded.day THEN api_run_days.attempts+1 ELSE 1 END WHERE api_run_days.day<>excluded.day OR api_run_days.attempts<? RETURNING attempts`).get(tenant,day,attemptsPerDay);
   if(!admitted)throw new AccessError(429,'RUN_BUDGET');
   const reservationId=randomUUID();
   this.#db.prepare("INSERT INTO api_run_reservations VALUES (?,?,'RESERVED',?)").run(reservationId,tenant,reserveBytes);
   return reservationId;
 }
 completeRun(reservationId,{runId,bytes,jobId,consumed,recovered=false}){
  if(typeof reservationId!=='string'||!id.test(reservationId)||typeof runId!=='string'||!id.test(runId)||!Number.isSafeInteger(bytes)||bytes<1)throw Error('Invalid run accounting');
  this.#db.exec('BEGIN IMMEDIATE');
  try{
   const reservation=this.#db.prepare("SELECT tenant,bytes FROM api_run_reservations WHERE id=? AND state='RESERVED'").get(reservationId);
   if(!reservation||bytes>reservation.bytes)throw Error('Reservation unavailable or exceeded');
   if(jobId!==undefined){
    const job=this.executionJob(jobId);
    if(!job||job.reservationId!==reservationId||job.state!==(recovered?'NEEDS_RECONCILIATION':'PENDING'))throw Error('Execution job unavailable');
    // Reviewed jobs are read only through their signed job endpoint. A raw
    // checksum report must not become an alternative verified-result route.
    if(this.#creditMode) {
     if(!Number.isSafeInteger(consumed)||consumed<1)throw Error('Verified execution usage required');
     if(!this.owns('execution',jobId,reservation.tenant))throw Error('Execution reservation unavailable');
     this.#credits.finish(jobId,{consumed,recovered,expectedTenant:reservation.tenant});
    }
    this.#db.prepare("UPDATE api_execution_jobs SET state='COMPLETE' WHERE job_id=?").run(jobId);
   }else this.bind('run',runId,reservation.tenant);
   this.#db.prepare("UPDATE api_run_reservations SET state='COMPLETE',bytes=? WHERE id=?").run(bytes,reservationId);
   this.#db.exec('COMMIT');
  }catch(e){this.#db.exec('ROLLBACK');throw e;}
 }
 close(){this.#db.close();}
}
