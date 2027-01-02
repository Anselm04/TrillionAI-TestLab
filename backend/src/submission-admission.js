import {DatabaseSync} from 'node:sqlite';
import {createHash,randomUUID} from 'node:crypto';
import {resolve} from 'node:path';
import {validateSubmissionManifest} from './submission-manifest.js';
const uuid=/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const tenant=/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$/;
const sha=/^[a-f0-9]{64}$/;
const dimensions=['tenantBytes','globalBytes','tenantCount','globalCount'];
const validPolicy=p=>p&&Object.keys(p).sort().join(',')===dimensions.slice().sort().join(',')&&dimensions.every(k=>Number.isSafeInteger(p[k])&&p[k]>0)&&p.tenantBytes<=p.globalBytes&&p.tenantCount<=p.globalCount;
// A separate durable custody tuple is written with each original manifest
// reservation and every state transition. It detects torn or lost counters,
// not an attacker rewriting both copies and externally retained authority.
export function inspectSubmissionReservationAccounting(database){
 const exists=name=>Boolean(database.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?").get(name));
 const base={scope:'RETAINED_SUBMISSION_RESERVATIONS',authorization:false};
 if(!exists('submission_policy')&&!exists('submission_reservation_custody')){
  const columns=new Set(database.prepare('PRAGMA table_info(submissions)').all().map(c=>c.name));
  if(['id','tenant','revision','bytes','files','state','created','staged_id'].every(c=>columns.has(c)))return {...base,status:'MISMATCH',issues:['RESERVATION_SCHEMA_OR_POLICY_INVALID']};
  return {...base,status:'NOT_AVAILABLE',issues:['LEGACY_RESERVATION_ACCOUNTING_NOT_AVAILABLE']};
 }
 try{
  if(!['submission_policy','submissions','submission_reservation_custody'].every(exists))throw Error('Incomplete schema');
  const rows=database.prepare('SELECT id,policy FROM submission_policy LIMIT 2').all();
  if(rows.length!==1||rows[0].id!==1||typeof rows[0].policy!=='string'||rows[0].policy.length>4096)throw Error('Invalid stored policy');
  const p=JSON.parse(rows[0].policy);if(!validPolicy(p)||JSON.stringify(Object.fromEntries(dimensions.map(k=>[k,p[k]])))!==rows[0].policy)throw Error('Invalid stored policy');
  const issues=[];
  const mismatch=database.prepare(`SELECT 1 FROM submissions s LEFT JOIN submission_reservation_custody c ON c.id=s.id
   WHERE c.id IS NULL OR c.tenant IS NOT s.tenant OR c.revision IS NOT s.revision OR c.bytes IS NOT s.bytes OR c.files IS NOT s.files OR c.created IS NOT s.created OR c.state IS NOT s.state OR c.staged_id IS NOT s.staged_id LIMIT 1`).get();
  const orphan=database.prepare('SELECT 1 FROM submission_reservation_custody c LEFT JOIN submissions s ON s.id=c.id WHERE s.id IS NULL LIMIT 1').get();
  if(mismatch||orphan)issues.push('RESERVATION_CUSTODY_MISMATCH');
  let globalBytes=0,globalCount=0;
  const usage=new Map();
  for(const r of database.prepare('SELECT id,tenant,revision,bytes,files,state,created,staged_id FROM submissions ORDER BY id').iterate()){
   if(!uuid.test(r.id??'')||!tenant.test(r.tenant??'')||!sha.test(r.revision??'')||!Number.isSafeInteger(r.bytes)||r.bytes<0||!Number.isSafeInteger(r.files)||r.files<1||r.files>10000||!Number.isSafeInteger(r.created)||r.created<0||!['RESERVED','STAGED','UNCERTAIN'].includes(r.state)||(r.state==='STAGED'?!uuid.test(r.staged_id??''):r.staged_id!==null)){
    if(!issues.includes('RESERVATION_ROW_INVALID'))issues.push('RESERVATION_ROW_INVALID');continue;
   }
   const t=usage.get(r.tenant)??{bytes:0,count:0};t.bytes+=r.bytes;t.count++;usage.set(r.tenant,t);
   globalBytes+=r.bytes;globalCount++;
   if(!Number.isSafeInteger(t.bytes)||t.bytes>p.tenantBytes||t.count>p.tenantCount)if(!issues.includes('TENANT_RESERVATION_BUDGET_MISMATCH'))issues.push('TENANT_RESERVATION_BUDGET_MISMATCH');
  }
  if(!Number.isSafeInteger(globalBytes)||globalBytes>p.globalBytes||globalCount>p.globalCount)issues.push('GLOBAL_RESERVATION_BUDGET_MISMATCH');
  return {...base,status:issues.length?'MISMATCH':'MATCHED',issues};
 }catch{return {...base,status:'MISMATCH',issues:['RESERVATION_SCHEMA_OR_POLICY_INVALID']};}
}
// Protected coordinator database; reserve before reading any customer bytes.
// Interrupted or uncertain uploads retain their full reservation.
export class SubmissionAdmission {
 #db;
 #policy;
 constructor(path,{tenantBytes=512*1024*1024,globalBytes=4*1024*1024*1024,tenantCount=20,globalCount=200}={}){
  this.#policy={tenantBytes,globalBytes,tenantCount,globalCount};
  if(typeof path!=='string'||resolve(path)!==path||!validPolicy(this.#policy))throw Error('Invalid submission admission policy');
  this.#db=new DatabaseSync(path);
  try{
   this.#db.exec(`PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
    CREATE TABLE IF NOT EXISTS submission_policy(id INTEGER PRIMARY KEY CHECK(id=1),policy TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS submissions(id TEXT PRIMARY KEY,tenant TEXT NOT NULL,revision TEXT NOT NULL,bytes INTEGER NOT NULL CHECK(bytes>=0),files INTEGER NOT NULL,state TEXT NOT NULL CHECK(state IN ('RESERVED','STAGED','UNCERTAIN')),created INTEGER NOT NULL,staged_id TEXT UNIQUE);
    CREATE INDEX IF NOT EXISTS submissions_tenant ON submissions(tenant);
    CREATE TABLE IF NOT EXISTS submission_reservation_custody(id TEXT PRIMARY KEY,tenant TEXT NOT NULL,revision TEXT NOT NULL,bytes INTEGER NOT NULL CHECK(bytes>=0),files INTEGER NOT NULL,state TEXT NOT NULL CHECK(state IN ('RESERVED','STAGED','UNCERTAIN')),created INTEGER NOT NULL,staged_id TEXT UNIQUE);`);
   const policy=JSON.stringify(this.#policy);
   if(!this.#db.prepare('SELECT policy FROM submission_policy WHERE id=1').get()&&(this.#db.prepare('SELECT 1 FROM submissions LIMIT 1').get()||this.#db.prepare('SELECT 1 FROM submission_reservation_custody LIMIT 1').get()))throw Error('Persistent submission policy mismatch');
   this.#db.prepare('INSERT OR IGNORE INTO submission_policy VALUES(1,?)').run(policy);
   if(this.#db.prepare('SELECT policy FROM submission_policy WHERE id=1').get().policy!==policy)throw Error('Persistent submission policy mismatch');
  }catch(e){this.#db.close();throw e;}
 }
 #assertAccounting(){
  const current=this.#db.prepare('SELECT policy FROM submission_policy WHERE id=1').get();
  if(current?.policy!==JSON.stringify(this.#policy)||inspectSubmissionReservationAccounting(this.#db).status!=='MATCHED')throw Error('Submission reservation accounting mismatch');
 }
 #row(tenantId,id){return this.#db.prepare('SELECT id,tenant AS tenantId,revision AS revisionSha256,bytes AS totalBytes,files AS fileCount,state,staged_id AS stagedId FROM submissions WHERE tenant=? AND id=?').get(tenantId,id)??null;}
 reserve({tenantId,entries}){
  const manifest=validateSubmissionManifest({tenantId,entries}),id=randomUUID(),p=this.#policy,created=Date.now();
  this.#db.exec('BEGIN IMMEDIATE');
  try{
   this.#assertAccounting();
   const t=this.#db.prepare('SELECT COUNT(*) AS n,COALESCE(SUM(bytes),0) AS bytes FROM submissions WHERE tenant=?').get(tenantId);
   const global=this.#db.prepare('SELECT COUNT(*) AS n,COALESCE(SUM(bytes),0) AS bytes FROM submissions').get();
   if(t.n>=p.tenantCount||global.n>=p.globalCount||manifest.totalBytes>p.tenantBytes-t.bytes||manifest.totalBytes>p.globalBytes-global.bytes)throw Error('Submission admission budget exceeded');
   for(const table of ['submissions','submission_reservation_custody'])this.#db.prepare("INSERT INTO "+table+" VALUES(?,?,?,?,?,'RESERVED',?,NULL)").run(id,tenantId,manifest.revisionSha256,manifest.totalBytes,manifest.fileCount,created);
   this.#db.exec('COMMIT');return {id,...manifest};
  }catch(e){this.#db.exec('ROLLBACK');throw e;}
 }
 get(tenantId,id){
  this.#db.exec('BEGIN');
  try{this.#assertAccounting();const r=this.#row(tenantId,id);this.#db.exec('COMMIT');return r;}
  catch(e){this.#db.exec('ROLLBACK');throw e;}
 }
 complete(tenantId,id,result){
  if(!result||result.tenantId!==tenantId||typeof result.id!=='string'||!uuid.test(result.id))throw Error('Invalid staged submission');
  if(typeof result.revisionSha256!=='string'||!sha.test(result.revisionSha256)||result.submissionKey!==createHash('sha256').update(JSON.stringify(['testlab-submission-v1',tenantId,result.revisionSha256])).digest('hex'))throw Error('Submission reservation mismatch');
  this.#db.exec('BEGIN IMMEDIATE');
  try{
   this.#assertAccounting();
   for(const table of ['submissions','submission_reservation_custody']){
    const changed=this.#db.prepare("UPDATE "+table+" SET state='STAGED',staged_id=? WHERE tenant=? AND id=? AND state='RESERVED' AND revision=? AND bytes=? AND files=?").run(result.id,tenantId,id,result.revisionSha256,result.totalBytes,result.fileCount);
    if(changed.changes!==1)throw Error('Submission reservation mismatch');
   }
   const row=this.#row(tenantId,id);this.#db.exec('COMMIT');return row;
  }catch(e){this.#db.exec('ROLLBACK');throw e;}
 }
 markUncertain(tenantId,id){
  this.#db.exec('BEGIN IMMEDIATE');
  try{
   this.#assertAccounting();
   const changes=['submissions','submission_reservation_custody'].map(table=>this.#db.prepare("UPDATE "+table+" SET state='UNCERTAIN' WHERE tenant=? AND id=? AND state='RESERVED'").run(tenantId,id).changes);
   if(changes[0]!==changes[1])throw Error('Submission reservation accounting mismatch');
   this.#db.exec('COMMIT');
  }catch(e){this.#db.exec('ROLLBACK');throw e;}
 }
 close(){this.#db.close();}
}
