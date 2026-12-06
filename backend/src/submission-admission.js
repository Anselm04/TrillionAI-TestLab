import {DatabaseSync} from 'node:sqlite';
import {randomUUID} from 'node:crypto';
import {resolve} from 'node:path';
import {validateSubmissionManifest} from './submission-manifest.js';

// Protected coordinator database; reserve before reading any customer bytes.
// Interrupted or uncertain uploads retain their full reservation.
export class SubmissionAdmission {
 #db;
 #policy;
 constructor(path,{tenantBytes=512*1024*1024,globalBytes=4*1024*1024*1024,tenantCount=20,globalCount=200}={}){
  if(typeof path!=='string'||resolve(path)!==path||
   ![tenantBytes,globalBytes,tenantCount,globalCount].every(x=>Number.isSafeInteger(x)&&x>0)||
   tenantBytes>globalBytes||tenantCount>globalCount)throw Error('Invalid submission admission policy');
  this.#policy={tenantBytes,globalBytes,tenantCount,globalCount};
  this.#db=new DatabaseSync(path);
  try{
   this.#db.exec(`PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
    CREATE TABLE IF NOT EXISTS submission_policy(id INTEGER PRIMARY KEY CHECK(id=1),policy TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS submissions(id TEXT PRIMARY KEY,tenant TEXT NOT NULL,revision TEXT NOT NULL,bytes INTEGER NOT NULL CHECK(bytes>=0),files INTEGER NOT NULL,state TEXT NOT NULL CHECK(state IN ('RESERVED','STAGED','UNCERTAIN')),created INTEGER NOT NULL,staged_id TEXT UNIQUE);
    CREATE INDEX IF NOT EXISTS submissions_tenant ON submissions(tenant);`);
   const policy=JSON.stringify(this.#policy);
   this.#db.prepare('INSERT OR IGNORE INTO submission_policy VALUES(1,?)').run(policy);
   if(this.#db.prepare('SELECT policy FROM submission_policy WHERE id=1').get().policy!==policy)throw Error('Persistent submission policy mismatch');
  }catch(e){this.#db.close();throw e;}
 }
 reserve({tenantId,entries}){
  const manifest=validateSubmissionManifest({tenantId,entries}),id=randomUUID(),p=this.#policy;
  this.#db.exec('BEGIN IMMEDIATE');
  try{
   const tenant=this.#db.prepare('SELECT COUNT(*) AS n,COALESCE(SUM(bytes),0) AS bytes FROM submissions WHERE tenant=?').get(tenantId);
   const global=this.#db.prepare('SELECT COUNT(*) AS n,COALESCE(SUM(bytes),0) AS bytes FROM submissions').get();
   if(tenant.n>=p.tenantCount||global.n>=p.globalCount||manifest.totalBytes>p.tenantBytes-tenant.bytes||manifest.totalBytes>p.globalBytes-global.bytes)throw Error('Submission admission budget exceeded');
   this.#db.prepare("INSERT INTO submissions VALUES(?,?,?,?,?,'RESERVED',?,NULL)").run(id,tenantId,manifest.revisionSha256,manifest.totalBytes,manifest.fileCount,Date.now());
   this.#db.exec('COMMIT');return {id,...manifest};
  }catch(e){this.#db.exec('ROLLBACK');throw e;}
 }
 get(tenantId,id){
  return this.#db.prepare('SELECT id,tenant AS tenantId,revision AS revisionSha256,bytes AS totalBytes,files AS fileCount,state,staged_id AS stagedId FROM submissions WHERE tenant=? AND id=?').get(tenantId,id)??null;
 }
 complete(tenantId,id,result){
  if(!result||result.tenantId!==tenantId||typeof result.id!=='string'||!/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(result.id))throw Error('Invalid staged submission');
  const changed=this.#db.prepare("UPDATE submissions SET state='STAGED',staged_id=? WHERE tenant=? AND id=? AND state='RESERVED' AND revision=? AND bytes=? AND files=?").run(result.id,tenantId,id,result.revisionSha256,result.totalBytes,result.fileCount);
  if(changed.changes!==1)throw Error('Submission reservation mismatch');
  return this.get(tenantId,id);
 }
 markUncertain(tenantId,id){
  this.#db.prepare("UPDATE submissions SET state='UNCERTAIN' WHERE tenant=? AND id=? AND state='RESERVED'").run(tenantId,id);
 }
 close(){this.#db.close();}
}
