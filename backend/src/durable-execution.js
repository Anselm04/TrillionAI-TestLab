import {DatabaseSync} from 'node:sqlite';
import {randomUUID,createHash} from 'node:crypto';
import {holdSqliteSupervisor} from './sqlite-supervisor.js';
import {normalizeProjectExecutionScope,sameProjectExecutionScope} from './project-execution-scope.js';
const id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const sha=/^[a-f0-9]{64}$/;
const valid=(x,r)=>typeof x==='string'&&r.test(x);
const hash=x=>createHash('sha256').update(x).digest('hex');
// A single trusted coordinator owns this database. Restart recovery is
// explicit and must occur only after the previous coordinator has stopped.
export class DurableExecution {
 #db; #path; #profiles; #scope; #active=new Map();
 constructor(path,{profiles,scope}={}){
  if(typeof path!=='string'||!path||path===':memory:'||!Array.isArray(profiles)||!profiles.length||profiles.length>500)throw Error('Persistent database and registered profiles required');
  this.#scope=normalizeProjectExecutionScope(scope);
  this.#profiles=new Map();
  for(const p of profiles){
   if(!valid(p?.id,id)||this.#profiles.has(p.id)||!valid(p.definitionSha256,sha)||typeof p.execute!=='function'||typeof p.verify!=='function')throw Error('Invalid profile');
   if(!sameProjectExecutionScope(this.#scope,normalizeProjectExecutionScope(p.scope)))throw Error('Execution profile scope mismatch');
   this.#profiles.set(p.id,Object.freeze({...p}));
  }
  this.#path=path;
  this.#db=new DatabaseSync(path);
  try {
  this.#db.exec(`PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
   CREATE TABLE IF NOT EXISTS execution_runs(
    id TEXT PRIMARY KEY, profile TEXT NOT NULL, definition TEXT NOT NULL,
    revision TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('QUEUED','RUNNING','VERIFIED','BLOCKED')),
    token TEXT, result TEXT, digest TEXT, created INTEGER NOT NULL
   );
   CREATE INDEX IF NOT EXISTS execution_queue ON execution_runs(state,created,id);
   CREATE TABLE IF NOT EXISTS execution_retests(parent_id TEXT PRIMARY KEY, child_id TEXT NOT NULL UNIQUE, root_id TEXT NOT NULL, attempt INTEGER NOT NULL);
   CREATE INDEX IF NOT EXISTS execution_retest_root ON execution_retests(root_id);
   CREATE TABLE IF NOT EXISTS execution_plan_cycles(cycle_id TEXT PRIMARY KEY, scope_digest TEXT NOT NULL);
   CREATE TABLE IF NOT EXISTS execution_plan_jobs(
    cycle_id TEXT NOT NULL, test_id TEXT NOT NULL, run_id TEXT NOT NULL UNIQUE,
    PRIMARY KEY(cycle_id,test_id)
   );
   CREATE TABLE IF NOT EXISTS execution_scope(
    singleton INTEGER PRIMARY KEY CHECK(singleton=1), tenant TEXT, project TEXT,
    CHECK((tenant IS NULL AND project IS NULL) OR (tenant IS NOT NULL AND project IS NOT NULL))
   );`);
  this.#db.exec('BEGIN IMMEDIATE');
  const prior=this.#db.prepare('SELECT tenant,project FROM execution_scope WHERE singleton=1').get();
  if(prior){
   const recorded=prior.tenant===null?null:normalizeProjectExecutionScope({tenantId:prior.tenant,projectId:prior.project});
   if(!sameProjectExecutionScope(recorded,this.#scope))throw Error('Execution journal scope mismatch');
  }else{
   // Legacy databases with any history may not be silently relabeled. A
   // fresh scoped journal is physically separated from legacy execution.
   if(this.#scope&&this.#db.prepare('SELECT EXISTS(SELECT 1 FROM execution_runs UNION ALL SELECT 1 FROM execution_plan_cycles UNION ALL SELECT 1 FROM execution_retests) AS present').get().present)
    throw Error('Execution journal scope mismatch: existing unscoped history');
   this.#db.prepare('INSERT INTO execution_scope VALUES(1,?,?)').run(this.#scope?.tenantId??null,this.#scope?.projectId??null);
  }
  this.#db.exec('COMMIT');
  }catch(error){
   try{this.#db.exec('ROLLBACK');}catch{/* no transaction */}
   this.#db.close();throw error;
  }
 }
 scope(){return this.#scope?{...this.#scope}:null;}
 acquireSupervisor(){
  return holdSqliteSupervisor(this.#path, 'Execution coordinator lock unavailable');
 }
 // The API may commit ownership under this UUID before allocating a row.
 // Only a full prepared context can reuse a UUID, never a plan or retest.
 prepareSubmission({profileId,revisionSha256,expectedDefinitionSha256}={}){
  const p=this.#profiles.get(profileId);
  if(!p||!valid(revisionSha256,sha)||(expectedDefinitionSha256!==undefined&&expectedDefinitionSha256!==p.definitionSha256))throw Error('Unknown profile or revision');
  return {runId:randomUUID(),profileId,revisionSha256,definitionSha256:p.definitionSha256};
 }
 submit({profileId,revisionSha256,expectedDefinitionSha256,planCycle,preparedRunId}={}){
  const p=this.#profiles.get(profileId);
  if(!p||!valid(revisionSha256,sha)||(expectedDefinitionSha256!==undefined&&expectedDefinitionSha256!==p.definitionSha256))throw Error('Unknown profile or revision');
  if(preparedRunId!==undefined){
   if(planCycle!==undefined||!valid(preparedRunId,/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/)||
      expectedDefinitionSha256!==p.definitionSha256)throw Error('Invalid prepared execution');
   const prior=this.get(preparedRunId);
   if(prior){
    const queued=prior.state==='QUEUED'&&prior.result===null;
    const cancelled=prior.state==='BLOCKED'&&prior.result?.reason==='CANCELLED_BEFORE_EXECUTION'&&
     prior.result.executionStarted===false;
    if(!prior.integrity||(!queued&&!cancelled)||prior.profileId!==profileId||
       prior.definitionSha256!==expectedDefinitionSha256||prior.revisionSha256!==revisionSha256)
     throw Error('Prepared execution context mismatch');
    return prior;
   }
  }
  const enqueue=()=>{
   const runId=preparedRunId??randomUUID();
   this.#db.prepare("INSERT INTO execution_runs(id,profile,definition,revision,state,created) VALUES (?,?,?,?,'QUEUED',?)").run(runId,profileId,p.definitionSha256,revisionSha256,Date.now());
   return this.get(runId);
  };
  if(planCycle===undefined)return enqueue();
  this.#db.exec('BEGIN IMMEDIATE');
  try{
   let job=this.findPlanRun(planCycle);
   if(job){
    if(job.profileId!==profileId||job.definitionSha256!==p.definitionSha256||job.revisionSha256!==revisionSha256)throw Error('Plan job context mismatch');
   }else{
    const {cycleId,scopeDigest,testId}=planCycle;
    this.#db.prepare('INSERT OR IGNORE INTO execution_plan_cycles VALUES (?,?)').run(cycleId,scopeDigest);
    job=enqueue();
    this.#db.prepare('INSERT INTO execution_plan_jobs VALUES (?,?,?)').run(cycleId,testId,job.runId);
   }
   this.#db.exec('COMMIT');
   return job;
  }catch(error){this.#db.exec('ROLLBACK');throw error;}
 }
 findPlanRun({cycleId,scopeDigest,testId}={}){
  if(!valid(cycleId,id)||!valid(scopeDigest,sha)||!valid(testId,id))throw Error('Invalid execution plan cycle');
  const cycle=this.#db.prepare('SELECT scope_digest AS digest FROM execution_plan_cycles WHERE cycle_id=?').get(cycleId);
  if(!cycle)return null;
  if(cycle.digest!==scopeDigest)throw Error('Execution plan cycle scope mismatch');
  const link=this.#db.prepare('SELECT run_id AS runId FROM execution_plan_jobs WHERE cycle_id=? AND test_id=?').get(cycleId,testId);
  if(!link)return null;
  const job=this.get(link.runId);
  if(!job)throw Error('Execution plan job missing');
  if(this.#profiles.get(job.profileId)?.definitionSha256!==job.definitionSha256)throw Error('Execution plan profile changed');
  return job;
 }
 reference(runId){
  if(!valid(runId,id))return null;
  // Never decode or disclose a result or a receipt in the discovery path.
  return this.#db.prepare(`SELECT id AS runId,profile AS profileId,definition AS definitionSha256,
   revision AS revisionSha256 FROM execution_runs WHERE id=?`).get(runId)??null;
 }
 get(runId){
  if(!valid(runId,id))return null;
  const r=this.#db.prepare('SELECT id,profile,definition,revision,state,result,digest FROM execution_runs WHERE id=?').get(runId);
  if(!r)return null;
  const integrity=r.result===null?r.digest===null:hash(r.result)===r.digest;
  const result=integrity&&r.result?JSON.parse(r.result):null;
  // A completed receipt may reconcile a charge after cancellation. Never
  // expose a late pass as a test observation, including for older journals.
  if(result?.recovery?.reason==='CANCEL_REQUESTED'&&result.observation?.status==='PASSED'){
   result.settlementReceipt=result.observation;
   delete result.observation;
  }
  return {runId:r.id,profileId:r.profile,definitionSha256:r.definition,revisionSha256:r.revision,state:integrity?r.state:'BLOCKED',result,integrity,productionReady:false,deploymentAuthorized:false};
 }
 // Recheck the exact stored observation with the current registered reviewer.
 async verifyStoredObservation({runId, observation, signal} = {}) {
  try {
   const job = this.get(runId);
   const profile = this.#profiles.get(job?.profileId);
   if (signal?.aborted || job?.state !== 'VERIFIED' || job.integrity !== true ||
       profile?.definitionSha256 !== job.definitionSha256 || !job.result?.observation ||
       JSON.stringify(job.result.observation) !== JSON.stringify(observation)) return false;
   const {profileId, definitionSha256, revisionSha256} = job;
   const context = {runId, profileId, definitionSha256, revisionSha256};
   if (await profile.verify(structuredClone(observation), context, signal) !== true || signal?.aborted) return false;
   const current = this.get(runId);
   return current?.state === 'VERIFIED' && current.integrity === true &&
    current.profileId === profileId && current.definitionSha256 === definitionSha256 &&
    current.revisionSha256 === revisionSha256 && JSON.stringify(current.result) === JSON.stringify(job.result);
  } catch {
   return false;
  }
 }
 // Bounded cursor scan. Use one journal per trusted project.
 historyPage({after=0,limit=100}={}){
  if(!Number.isSafeInteger(after)||after<0||!Number.isSafeInteger(limit)||limit<1||limit>500)throw Error('Invalid history page');
  const rows=this.#db.prepare('SELECT rowid AS sequence,id FROM execution_runs WHERE rowid>? ORDER BY rowid LIMIT ?').all(after,limit+1);
  const page=rows.slice(0,limit);
  return {entries:page.map(r=>({sequence:r.sequence,...this.get(r.id)})),nextCursor:page.at(-1)?.sequence??after,hasMore:rows.length>limit};
 }
 // Retests are permitted only for a reverified failed execution of a
 // currently registered, unchanged profile. No automatic replay of blocked runs.
 async scheduleRetest({parentRunId,verifyStoredObservation,maxAttempts=2,signal}={}){
  if(!valid(parentRunId,id)||typeof verifyStoredObservation!=='function'||!Number.isSafeInteger(maxAttempts)||maxAttempts<1||maxAttempts>3)throw Error('Invalid retest request');
  const parent=this.get(parentRunId),o=parent?.result?.observation;
  if(signal?.aborted||parent?.state!=='VERIFIED'||parent.integrity!==true||o?.status!=='FAILED'||o.runId!==parentRunId||o.definitionSha256!==parent.definitionSha256||o.revisionSha256!==parent.revisionSha256)return {status:'NOT_ELIGIBLE'};
  const profile=this.#profiles.get(parent.profileId);
  if(!profile||profile.definitionSha256!==parent.definitionSha256)return {status:'PROFILE_CHANGED'};
  try{if(await verifyStoredObservation(structuredClone(o),{runId:parentRunId,profileId:parent.profileId,revisionSha256:parent.revisionSha256,definitionSha256:parent.definitionSha256})!==true||signal?.aborted)return {status:'NOT_ELIGIBLE'};}catch{return {status:'NOT_ELIGIBLE'};}
  this.#db.exec('BEGIN IMMEDIATE');
  try{
   const current=this.get(parentRunId);
   if(current?.state!=='VERIFIED'||current.integrity!==true||JSON.stringify(current.result)!==JSON.stringify(parent.result)){this.#db.exec('COMMIT');return {status:'NOT_ELIGIBLE'};}
   const existing=this.#db.prepare('SELECT child_id FROM execution_retests WHERE parent_id=?').get(parentRunId);
   if(existing){this.#db.exec('COMMIT');return {status:'ALREADY_SCHEDULED',runId:existing.child_id};}
   const lineage=this.#db.prepare('SELECT root_id,attempt FROM execution_retests WHERE child_id=?').get(parentRunId);
   const rootId=lineage?.root_id??parentRunId,attempt=(lineage?.attempt??0)+1;
   if(attempt>maxAttempts){this.#db.exec('COMMIT');return {status:'RETRY_BUDGET_EXHAUSTED'};}
   const runId=randomUUID();
   this.#db.prepare("INSERT INTO execution_runs(id,profile,definition,revision,state,created) VALUES (?,?,?,?,'QUEUED',?)").run(runId,parent.profileId,parent.definitionSha256,parent.revisionSha256,Date.now());
   this.#db.prepare('INSERT INTO execution_retests(parent_id,child_id,root_id,attempt) VALUES (?,?,?,?)').run(parentRunId,runId,rootId,attempt);
   this.#db.exec('COMMIT');
   return {status:'SCHEDULED',runId,rootId,attempt};
  }catch(e){this.#db.exec('ROLLBACK');throw e;}
 }
 recoverInterrupted(){
  const result=JSON.stringify({reason:'INTERRUPTED_EXECUTION_REQUIRES_REVIEW'});
  const changed=Number(this.#db.prepare("UPDATE execution_runs SET state='BLOCKED',token=NULL,result=?,digest=? WHERE state='RUNNING'").run(result,hash(result)).changes);
  for(const controller of this.#active.values())controller.abort();
  return changed;
 }
 async confirmRecovered({runId,observation,verifyStored}={}){
  const job=this.get(runId);
  const before=job?.result;
  const profile=this.#profiles.get(job?.profileId);
  if(job?.state!=='BLOCKED'||!job.integrity||!profile||profile.definitionSha256!==job.definitionSha256||
     !['INTERRUPTED_EXECUTION_REQUIRES_REVIEW','EXECUTION_OR_VERIFICATION_FAILED','CANCEL_REQUESTED'].includes(before?.reason)||
     !observation||observation.runId!==runId||observation.profileId!==job.profileId||
     observation.definitionSha256!==job.definitionSha256||observation.revisionSha256!==job.revisionSha256||
     !valid(observation.evidenceId,id)||!['PASSED','FAILED'].includes(observation.status)||typeof verifyStored!=='function')return null;
  const encoded=JSON.stringify(observation);
  if(Buffer.byteLength(encoded)>262144)return null;
  const checked=JSON.parse(encoded);
  if(await verifyStored(checked,job)!==true||JSON.stringify(checked)!==encoded)return null;
  const result=JSON.stringify({observation:checked,...(before.reason==='CANCEL_REQUESTED'?{recovery:{reason:'CANCEL_REQUESTED',disposition:'COMPLETED_RECEIPT_INDEPENDENTLY_VERIFIED'}}:{})});
  const updated=this.#db.prepare("UPDATE execution_runs SET state='VERIFIED',result=?,digest=? WHERE id=? AND state='BLOCKED' AND digest=?")
   .run(result,hash(result),runId,hash(JSON.stringify(before)));
  return updated.changes===1?this.get(runId):null;
 }
 cancel(runId){
  if(!valid(runId,id))throw Error('Invalid cancellation identity');
  const queued=JSON.stringify({reason:'CANCELLED_BEFORE_EXECUTION',executionStarted:false});
  if(this.#db.prepare("UPDATE execution_runs SET state='BLOCKED',token=NULL,result=?,digest=? WHERE id=? AND state='QUEUED'").run(queued,hash(queued),runId).changes===1)return {status:'CANCELLED_BEFORE_EXECUTION',runId};
  const running=JSON.stringify({reason:'CANCEL_REQUESTED',executionStarted:true,terminationVerified:false});
  if(this.#db.prepare("UPDATE execution_runs SET state='BLOCKED',token=NULL,result=?,digest=? WHERE id=? AND state='RUNNING'").run(running,hash(running),runId).changes===1){
   this.#active.get(runId)?.abort();return {status:'CANCEL_REQUESTED',runId,terminationVerified:false};
  }
  return {status:this.get(runId)?'ALREADY_TERMINAL':'NOT_FOUND',runId};
 }
 async runNext({checkCapacity,signal,expectedRunId}={}){
  if(typeof checkCapacity!=='function'||(expectedRunId!==undefined&&!valid(expectedRunId,id)))throw Error('Capacity gate required');
  if(this.#active.size)return {status:'IDLE_OR_BUSY'};
  if(signal?.aborted||await checkCapacity()!==true||signal?.aborted)return {status:'PAUSED'};
  if(this.#active.size)return {status:'IDLE_OR_BUSY'};
  const token=randomUUID();
  const row=this.#db.prepare("UPDATE execution_runs SET state='RUNNING',token=? WHERE id=(SELECT id FROM execution_runs WHERE state='QUEUED' AND (? IS NULL OR id=?) ORDER BY created,id LIMIT 1) AND NOT EXISTS(SELECT 1 FROM execution_runs WHERE state='RUNNING') RETURNING id,profile,definition,revision").get(token,expectedRunId??null,expectedRunId??null);
  if(!row)return {status:'IDLE_OR_BUSY'};
  const controller=new AbortController();this.#active.set(row.id,controller);
  signal=signal?AbortSignal.any([signal,controller.signal]):controller.signal;
  const context={runId:row.id,profileId:row.profile,definitionSha256:row.definition,revisionSha256:row.revision};
  try{
  let state='BLOCKED',body={reason:'EXECUTION_OR_VERIFICATION_FAILED'};
  try{
   const p=this.#profiles.get(row.profile);
   if(!p||p.definitionSha256!==row.definition||signal?.aborted)throw Error('Profile mismatch or cancellation');
   const observation=await p.execute(structuredClone(context),signal);
   if(signal?.aborted||!observation||observation.runId!==row.id||observation.profileId!==row.profile||observation.definitionSha256!==row.definition||observation.revisionSha256!==row.revision||!valid(observation.evidenceId,id)||!['PASSED','FAILED'].includes(observation.status))throw Error('Invalid observation');
   const encoded=JSON.stringify(observation);
   if(Buffer.byteLength(encoded)>262144)throw Error('Evidence summary too large');
   const canonical=JSON.parse(encoded);
   if(await p.verify(structuredClone(canonical),structuredClone(context),signal)!==true||signal?.aborted)throw Error('Unverified');
   state='VERIFIED';body={observation:canonical};
  }catch{}
  const result=JSON.stringify(body);
  const updated=this.#db.prepare("UPDATE execution_runs SET state=?,result=?,digest=?,token=NULL WHERE id=? AND state='RUNNING' AND token=?").run(state,result,hash(result),row.id,token);
  return updated.changes===1?this.get(row.id):{status:'STALE_EXECUTION'};
  }finally{this.#active.delete(row.id);}
 }
 close(){if(this.#active.size)throw Error('Cancel and await active execution before closing');this.#db.close();}
}

