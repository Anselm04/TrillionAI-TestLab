import {bindHcieStorageIdentity} from './hcie-storage-identity.js';
import {canonicalReviewEvidence, canonicalReuseEvidence} from './hcie-review-evidence.js';
import {DatabaseSync} from 'node:sqlite';
import {createHash,randomUUID} from 'node:crypto';
const sha=/^[a-f0-9]{64}$/;
const valid=v=>typeof v==='string'&&sha.test(v);
const hash=v=>createHash('sha256').update(v).digest('hex');
const integer=(v,a,b)=>Number.isSafeInteger(v)&&v>=a&&v<=b;
const pathOK=p=>typeof p==='string'&&p.length>0&&p.length<=4096&&!p.includes('\\')&&!p.includes('\0')&&p.split('/').every(x=>x&&x!=='.'&&x!=='..');
// Trusted coordinator, operator-protected DB, one revision and analysis policy.
// Expired leases are fenced. Map output is analysis, never a test verdict.
export class HcieMapQueue {
 #db;#revision;#policy;#attempts;#quota;#tenant;#run;#storageIdentity;
 constructor(path,{revisionSha256,policySha256,maxAttempts=3,maxTasks=1000000,tenantId,runId}={}){
  if(typeof path!=='string'||!path||path===':memory:'||!valid(revisionSha256)||!valid(policySha256)||!integer(maxAttempts,1,10)||!integer(maxTasks,1,10000000))throw Error('Invalid map queue policy');
  if (tenantId !== undefined && (typeof tenantId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/.test(tenantId))) throw Error('Invalid map queue tenant');
  if ((tenantId !== undefined || runId !== undefined) &&
      (tenantId === undefined || typeof runId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/.test(runId))) throw Error('Invalid map queue run');
  this.#tenant = tenantId;
  this.#run = runId;
  this.#revision=revisionSha256;this.#policy=policySha256;this.#attempts=maxAttempts;this.#quota=maxTasks;this.#db=new DatabaseSync(path);
  try{
   this.#db.exec(`PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000;
    CREATE TABLE IF NOT EXISTS map_meta(id INTEGER PRIMARY KEY CHECK(id=1),binding TEXT NOT NULL,total INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS map_tasks(seq INTEGER PRIMARY KEY,id TEXT NOT NULL UNIQUE,descriptor TEXT NOT NULL,state TEXT NOT NULL CHECK(state IN ('QUEUED','LEASED','ANALYZED','INCOMPLETE')),attempt INTEGER NOT NULL DEFAULT 0,token TEXT,until_ms INTEGER,result TEXT,digest TEXT);
    CREATE TABLE IF NOT EXISTS map_submission_receipts(task_id TEXT PRIMARY KEY, receipt TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS map_worker_leases(
     task_id TEXT PRIMARY KEY,token TEXT NOT NULL,worker_id TEXT NOT NULL,attempt_until_ms INTEGER NOT NULL
    );
    CREATE TRIGGER IF NOT EXISTS map_release_worker AFTER UPDATE OF state ON map_tasks
     WHEN OLD.state='LEASED' AND NEW.state!='LEASED' BEGIN
      DELETE FROM map_worker_leases WHERE task_id=OLD.id;
     END;
    CREATE INDEX IF NOT EXISTS map_ready ON map_tasks(state,seq);
    CREATE INDEX IF NOT EXISTS map_expiry ON map_tasks(state,until_ms);`);
   const binding=JSON.stringify({revisionSha256,policySha256,maxAttempts,maxTasks,tenantId,runId});
   this.#db.prepare('INSERT OR IGNORE INTO map_meta(id,binding) VALUES(1,?)').run(binding);
   // Read counters and rows from one SQLite snapshot. Enqueue is append-only,
   // so a missing row, sequence gap or lost counter must block reopening.
   const meta = this.#db.prepare(`
    SELECT binding,total,(SELECT COUNT(*) FROM map_tasks) AS entries,
           (SELECT COALESCE(MAX(seq),0) FROM map_tasks) AS last
    FROM map_meta WHERE id=1
   `).get();
   if(meta.binding!==binding)throw Error('Queue policy mismatch');
   if(meta.total!==meta.entries || meta.entries!==meta.last || meta.total>this.#quota) {
    throw Error('Map quota accounting mismatch');
   }
    this.#storageIdentity=bindHcieStorageIdentity(path);
  }catch(e){this.#db.close();throw e;}
 }
 storageIdentity(){return this.#storageIdentity();}
 #tx(fn){this.#db.exec('BEGIN IMMEDIATE');try{const r=fn();this.#db.exec('COMMIT');return r;}catch(e){this.#db.exec('ROLLBACK');throw e;}}
 assertWorkerScope({tenantId, runId, revisionSha256, policySha256, maxTasks}) {
  if (this.#tenant === undefined || tenantId !== this.#tenant || runId !== this.#run || revisionSha256 !== this.#revision ||
      policySha256 !== this.#policy || maxTasks !== this.#quota) throw Error('Worker queue scope mismatch');
 }
 #descriptor({sourcePath, index, id, chunkSha256}, manifestSha256) {
  return JSON.stringify({
   revisionSha256: this.#revision, policySha256: this.#policy, path: sourcePath,
   index, chunkId: id, chunkSha256, manifestSha256
  });
 }
 #readDescriptor(taskId, body) {
  if (hash(body) !== taskId) throw Error('Stored map integrity mismatch');
  return JSON.parse(body);
 }
 #entry(row) {
  if (row.result !== null ? hash(row.result) !== row.digest : row.digest !== null) {
   throw Error('Stored map integrity mismatch');
  }
  const descriptor = this.#readDescriptor(row.id, row.descriptor);
  const result = row.result === null ? null : JSON.parse(row.result);
  const task = {taskId: row.id, ...descriptor};
  if (result && (result.status !== row.state || result.chunkId !== task.chunkId ||
      result.chunkSha256 !== task.chunkSha256 || result.policySha256 !== task.policySha256 ||
      (result.workerId !== undefined && (typeof result.workerId !== 'string' ||
       !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(result.workerId) ||
       result.workerId === result.reviewEvidence?.reviewerId || result.reuseEvidence)))) {
   throw Error('Stored map result binding mismatch');
  }
  if (row.state === 'ANALYZED') canonicalReviewEvidence(task, result, result?.reviewEvidence);
  if (result?.reuseEvidence) canonicalReuseEvidence(task, result.reuseEvidence);
  return {cursor: row.seq, ...task, state: row.state, attempt: row.attempt, result};
 }
 taskForChunk(chunk, manifestSha256) {
  if (chunk?.revisionSha256 !== this.#revision || !pathOK(chunk.sourcePath) ||
      !integer(chunk.index, 0, 999999) || !valid(chunk.id) || !valid(chunk.chunkSha256) || !valid(manifestSha256)) {
   throw Error('Invalid map chunk lookup');
  }
  const descriptor = this.#descriptor(chunk, manifestSha256);
  const row = this.#db.prepare('SELECT seq,id,descriptor,state,attempt,result,digest FROM map_tasks WHERE id=?')
   .get(hash(descriptor));
  return row ? this.#entry(row) : null;
 }
 recordReviewedReuse({taskId, summary, reviewEvidence, reuseEvidence}) {
  if (this.#tenant === undefined || !valid(taskId) || typeof summary !== 'string' || summary.length > 16384) {
   throw Error('Invalid reviewed reuse result');
  }
  return this.#tx(() => {
   const row = this.#db.prepare("SELECT descriptor FROM map_tasks WHERE id=? AND state='QUEUED' AND attempt=0").get(taskId);
   if (!row) return false;
   const task = {taskId, ...this.#readDescriptor(taskId, row.descriptor)};
   const {chunkId, chunkSha256, policySha256} = task;
   const candidate = {status: 'ANALYZED', summary, chunkId, chunkSha256, policySha256};
   const body = JSON.stringify({
    ...candidate,
    reviewEvidence: canonicalReviewEvidence(task, candidate, reviewEvidence),
    reuseEvidence: canonicalReuseEvidence(task, reuseEvidence)
   });
   return this.#db.prepare("UPDATE map_tasks SET state='ANALYZED',result=?,digest=? WHERE id=?")
    .run(body, hash(body), taskId).changes === 1;
  });
 }
 enqueue({chunks,path,expectedManifestSha256,after=-1,limit=128}={}){
  if(typeof chunks?.page!=='function'||!pathOK(path)||!valid(expectedManifestSha256)||!integer(after,-1,1000000)||!integer(limit,1,256))throw Error('Invalid map input');
  const page=chunks.page({path,after,limit});
  if(page.manifestSha256!==expectedManifestSha256||!Array.isArray(page.entries)||page.entries.length>limit||page.nextCursor!==(page.entries.at(-1)?.index??after)||typeof page.hasMore!=='boolean'||(page.hasMore&&page.entries.length!==limit))throw Error('Manifest binding mismatch');
  const tasks=page.entries.map((d,i)=>{
   const {id,...body}=d;
   if(d.revisionSha256!==this.#revision||d.sourcePath!==path||d.index!==after+i+1||!valid(id)||hash(JSON.stringify(body))!==id||!valid(d.chunkSha256)||!valid(d.sourceHash))throw Error('Invalid map descriptor');
   const descriptor=this.#descriptor(d,expectedManifestSha256);
   return {id:hash(descriptor),descriptor};
  });
  return this.#tx(()=>{
   let total=this.#db.prepare('SELECT total FROM map_meta WHERE id=1').get().total,added=0;
   const existing=this.#db.prepare('SELECT descriptor FROM map_tasks WHERE id=?'),insert=this.#db.prepare("INSERT INTO map_tasks(id,descriptor,state) VALUES(?,?,'QUEUED')");
   for(const t of tasks){
    const old=existing.get(t.id);if(old){if(old.descriptor!==t.descriptor)throw Error('Task identity conflict');continue;}
    if(total>=this.#quota)throw Error('Map quota exhausted');
    insert.run(t.id,t.descriptor);total++;added++;
   }
   this.#db.prepare('UPDATE map_meta SET total=? WHERE id=1').run(total);
   return {added,nextCursor:page.nextCursor,hasMore:page.hasMore};
  });
 }
 // Lookup is only available to the trusted admission layer after authentication.
 // Never recover by worker identity alone, even when exactly one lease exists.
 recoverWorkerLease({workerId,taskId,token}) {
  if (!valid(taskId) || typeof token !== 'string' || typeof workerId !== 'string') return null;
  const row = this.#db.prepare(`
   SELECT t.descriptor,t.attempt,t.until_ms AS expiresAt,w.attempt_until_ms AS attemptExpiresAt
   FROM map_tasks AS t JOIN map_worker_leases AS w ON w.task_id=t.id AND w.token=t.token
   WHERE t.state='LEASED' AND t.id=? AND t.token=? AND w.worker_id=? AND t.until_ms>?
  `).get(taskId,token,workerId,Date.now());
  if (!row) return null;
  if (!integer(row.attemptExpiresAt,row.expiresAt,row.expiresAt+300000)) throw Error('Invalid stored worker deadline');
  const {attempt,expiresAt,attemptExpiresAt} = row;
  return {taskId,...this.#readDescriptor(taskId,row.descriptor),attempt,token,expiresAt,attemptExpiresAt};
 }
 claim({leaseMs=30000,workerId,maxActive,maxAttemptMs,reviewing=[]}={}){
  const remote = workerId !== undefined;
  if (remote && (typeof workerId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(workerId) ||
      !integer(maxActive,1,1024) || !integer(maxAttemptMs,leaseMs,300000) ||
      !Array.isArray(reviewing) || reviewing.length>maxActive)) throw Error('Invalid remote lease policy');
  if(!integer(leaseMs,100,300000))throw Error('Invalid lease');
  return this.#tx(()=>{
   const now=Date.now();
   this.#reapExpired(now);
   if (remote) {
    // Count surviving leases and reviews together, including work from a
    // previous supervisor. A pre-upgrade lease has no owner and must drain.
    const live=this.#db.prepare(`
     SELECT w.worker_id FROM map_tasks AS t
     LEFT JOIN map_worker_leases AS w ON w.task_id=t.id AND w.token=t.token
     WHERE t.state='LEASED' AND t.until_ms>? LIMIT ?
    `).all(now,maxActive);
    const occupied=new Set(reviewing);
    for (const row of live) {
     if (!row.worker_id) return null;
     occupied.add(row.worker_id);
    }
    if (live.length>=maxActive || occupied.size>=maxActive || occupied.has(workerId)) return null;
   }
   const token=randomUUID(),expiresAt=now+leaseMs;
   const row=this.#db.prepare("UPDATE map_tasks SET state='LEASED',attempt=attempt+1,token=?,until_ms=? WHERE seq=(SELECT seq FROM map_tasks WHERE state='QUEUED' ORDER BY seq LIMIT 1) RETURNING id,descriptor,attempt").get(token,expiresAt);
   if (row && remote) {
    this.#db.prepare('INSERT INTO map_worker_leases(task_id,token,worker_id,attempt_until_ms) VALUES(?,?,?,?)')
     .run(row.id,token,workerId,now+maxAttemptMs);
   }
   return row?{taskId:row.id,...this.#readDescriptor(row.id,row.descriptor),attempt:row.attempt,token,expiresAt}:null;
  });
 }
 #reapExpired(now) {
  return this.#db.prepare("UPDATE map_tasks SET state=CASE WHEN attempt>=? THEN 'INCOMPLETE' ELSE 'QUEUED' END,token=NULL,until_ms=NULL WHERE seq IN (SELECT seq FROM map_tasks WHERE state='LEASED' AND until_ms<=? ORDER BY until_ms,seq LIMIT 256)").run(this.#attempts,now).changes;
 }
 reapExpired() {
  return this.#tx(() => this.#reapExpired(Date.now()));
 }
 // Extend only a currently valid fenced lease. An expired or reassigned
 // task can never be revived by its previous worker.
 renew({taskId, token, leaseMs = 30000, attemptExpiresAt = Number.MAX_SAFE_INTEGER} = {}) {
  if (!valid(taskId) || typeof token !== 'string' || !integer(leaseMs, 100, 300000) ||
      !integer(attemptExpiresAt, 1, Number.MAX_SAFE_INTEGER)) throw Error('Invalid map lease renewal');
  return this.#tx(() => {
   const now = Date.now();
   const row = this.#db.prepare(`
    UPDATE map_tasks SET until_ms=MAX(until_ms,?)
     WHERE id=? AND state='LEASED' AND token=? AND until_ms>? AND until_ms<=?
       AND NOT EXISTS (SELECT 1 FROM map_worker_leases WHERE task_id=map_tasks.id
                       AND (token<>map_tasks.token OR attempt_until_ms<?))
     RETURNING until_ms
   `).get(Math.min(now + leaseMs, attemptExpiresAt), taskId, token, now, attemptExpiresAt, Math.min(now + leaseMs, attemptExpiresAt));
   return row ? {expiresAt: row.until_ms} : null;
  });
 }
 defer({taskId,token}={}){
  if(!valid(taskId)||typeof token!=='string')throw Error('Invalid map lease');
  return this.#tx(()=>this.#db.prepare("UPDATE map_tasks SET state=CASE WHEN attempt>=? THEN 'INCOMPLETE' ELSE 'QUEUED' END,token=NULL,until_ms=NULL WHERE id=? AND state='LEASED' AND token=? AND until_ms>?").run(this.#attempts,taskId,token,Date.now()).changes===1);
 }
 hasSubmissionReceipt(taskId, receipt) {
  if (!valid(taskId) || !valid(receipt)) return false;
  const row = this.#db.prepare(`
   SELECT t.seq,t.id,t.descriptor,t.state,t.attempt,t.result,t.digest
   FROM map_submission_receipts AS r JOIN map_tasks AS t ON t.id=r.task_id
   WHERE r.task_id=? AND r.receipt=?
  `).get(taskId, receipt);
  if (!row) return false;
  const task = this.#entry(row);
  if (!['ANALYZED', 'INCOMPLETE'].includes(task.state) || task.result?.status !== task.state) {
   throw Error('Stored map receipt integrity mismatch');
  }
  return true;
 }
 complete({taskId,token,result,receipt}={}){
  if(!valid(taskId)||typeof token!=='string'||!result||!['ANALYZED','INCOMPLETE'].includes(result.status)||typeof result.summary!=='string'||result.summary.length>16384||!valid(result.chunkId)||!valid(result.chunkSha256)||!valid(result.policySha256))throw Error('Invalid map result');
  if (receipt !== undefined && !valid(receipt)) throw Error('Invalid map submission receipt');
  // Store only allowlisted fields. No engine verdict or claimed certification.
  const candidate={status:result.status,summary:result.summary,chunkId:result.chunkId,chunkSha256:result.chunkSha256,policySha256:result.policySha256};
  return this.#tx(()=>{
   const row=this.#db.prepare("SELECT descriptor FROM map_tasks WHERE id=? AND state='LEASED' AND token=? AND until_ms>?").get(taskId,token,Date.now());
   if(!row)return false;
   const d=this.#readDescriptor(taskId,row.descriptor);
   if(result.chunkId!==d.chunkId||result.chunkSha256!==d.chunkSha256||result.policySha256!==d.policySha256)throw Error('Result binding mismatch');
   const reviewEvidence=result.status==='ANALYZED'?canonicalReviewEvidence({taskId,...d},candidate,result.reviewEvidence):null;
   // Keep execution provenance in the queue without making reduction identity
   // depend on which eligible worker won a scheduling race.
   const owner = this.#db.prepare('SELECT worker_id AS workerId FROM map_worker_leases WHERE task_id=? AND token=?')
    .get(taskId,token);
   if (owner && owner.workerId === reviewEvidence?.reviewerId) throw Error('Worker cannot review its own result');
   const body=JSON.stringify({...candidate,reviewEvidence,...owner});
   const changed = this.#db.prepare("UPDATE map_tasks SET state=?,result=?,digest=?,token=NULL,until_ms=NULL WHERE id=? AND token=? AND until_ms>?")
    .run(result.status,body,hash(body),taskId,token,Date.now()).changes === 1;
   if (changed && receipt !== undefined) {
    this.#db.prepare('INSERT INTO map_submission_receipts VALUES(?,?)').run(taskId, receipt);
   }
   return changed;
  });
 }
 page({after=0,limit=128}={}){
  if(!integer(after,0,Number.MAX_SAFE_INTEGER)||!integer(limit,1,256))throw Error('Invalid queue cursor');
  const rows=this.#db.prepare('SELECT seq,id,descriptor,state,attempt,result,digest FROM map_tasks WHERE seq>? ORDER BY seq LIMIT ?').all(after,limit+1);
  const entries=rows.slice(0,limit).map(row=>this.#entry(row));
  return {entries,nextCursor:entries.at(-1)?.cursor??after,hasMore:rows.length>limit,analysisComplete:false,testingComplete:false};
 }
 close(){this.#db.close();}
}
