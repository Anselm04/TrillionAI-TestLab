import {DatabaseSync} from 'node:sqlite';
import {isAbsolute} from 'node:path';
import {randomUUID} from 'node:crypto';
import {AccessError} from './api-access.js';
const id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
// One API coordinator owns this durable admission and ownership database.
// No automatic spend: these are hard request limits, not billing credits.
export class ApiResources {
 #db;
 constructor(path){
  if(typeof path!=='string'||!isAbsolute(path))throw Error('Absolute persistent API database required');
  this.#db=new DatabaseSync(path);
  this.#db.exec(`PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
   CREATE TABLE IF NOT EXISTS api_ownership(kind TEXT NOT NULL,id TEXT NOT NULL,tenant TEXT NOT NULL,PRIMARY KEY(kind,id));
   CREATE TABLE IF NOT EXISTS api_limits(tenant TEXT PRIMARY KEY,window INTEGER NOT NULL,count INTEGER NOT NULL);
   CREATE TABLE IF NOT EXISTS api_run_days(tenant TEXT PRIMARY KEY,day INTEGER NOT NULL,attempts INTEGER NOT NULL);
   CREATE TABLE IF NOT EXISTS api_run_reservations(id TEXT PRIMARY KEY,tenant TEXT NOT NULL,state TEXT NOT NULL,bytes INTEGER NOT NULL);
   CREATE INDEX IF NOT EXISTS api_run_tenant ON api_run_reservations(tenant);`);
 }
 bind(kind,resourceId,tenant){
  if(!['run','mobile'].includes(kind)||![resourceId,tenant].every(x=>typeof x==='string'&&id.test(x)))throw Error('Invalid resource owner');
  this.#db.prepare('INSERT OR IGNORE INTO api_ownership VALUES (?,?,?)').run(kind,resourceId,tenant);
  if(!this.owns(kind,resourceId,tenant))throw Error('Resource already owned');
 }
 owns(kind,resourceId,tenant){return this.#db.prepare('SELECT tenant FROM api_ownership WHERE kind=? AND id=?').get(kind,resourceId)?.tenant===tenant;}
 admit(tenant,{now=Date.now(),limit=60,windowMs=60000}={}){
  if(typeof tenant!=='string'||!id.test(tenant)||!Number.isSafeInteger(now)||now<0||!Number.isInteger(limit)||limit<1||limit>10000||!Number.isInteger(windowMs)||windowMs<1000||windowMs>3600000)throw Error('Invalid admission policy');
  const window=Math.floor(now/windowMs);
  const row=this.#db.prepare(`INSERT INTO api_limits VALUES (?,?,1) ON CONFLICT(tenant) DO UPDATE SET window=excluded.window,count=CASE WHEN api_limits.window=excluded.window THEN api_limits.count+1 ELSE 1 END WHERE api_limits.window<>excluded.window OR api_limits.count<? RETURNING count`).get(tenant,window,limit);
  if(!row)throw new AccessError(429,'REQUEST_LIMIT');
 }
 reserveRun(tenant,{now=Date.now(),attemptsPerDay=20,maxReports=100,maxBytes=128*1024*1024,reserveBytes=4*1024*1024}={}){
  if(typeof tenant!=='string'||!id.test(tenant)||![now,attemptsPerDay,maxReports,maxBytes,reserveBytes].every(Number.isSafeInteger)||now<0||attemptsPerDay<1||attemptsPerDay>10000||maxReports<1||maxReports>100000||reserveBytes<1||reserveBytes>maxBytes||maxBytes>1024*1024*1024)throw Error('Invalid run budget');
  this.#db.exec('BEGIN IMMEDIATE');
  try{
   const day=Math.floor(now/86400000);
   const usage=this.#db.prepare('SELECT COUNT(*) AS reports,COALESCE(SUM(bytes),0) AS bytes FROM api_run_reservations WHERE tenant=?').get(tenant);
   if(usage.reports>=maxReports||usage.bytes>maxBytes-reserveBytes)throw new AccessError(429,'STORAGE_BUDGET');
   const admitted=this.#db.prepare(`INSERT INTO api_run_days VALUES (?,?,1) ON CONFLICT(tenant) DO UPDATE SET day=excluded.day,attempts=CASE WHEN api_run_days.day=excluded.day THEN api_run_days.attempts+1 ELSE 1 END WHERE api_run_days.day<>excluded.day OR api_run_days.attempts<? RETURNING attempts`).get(tenant,day,attemptsPerDay);
   if(!admitted)throw new AccessError(429,'RUN_BUDGET');
   const reservationId=randomUUID();
   this.#db.prepare("INSERT INTO api_run_reservations VALUES (?,?,'RESERVED',?)").run(reservationId,tenant,reserveBytes);
   this.#db.exec('COMMIT');return reservationId;
  }catch(e){this.#db.exec('ROLLBACK');throw e;}
 }
 completeRun(reservationId,{runId,bytes}){
  if(typeof reservationId!=='string'||!id.test(reservationId)||typeof runId!=='string'||!id.test(runId)||!Number.isSafeInteger(bytes)||bytes<1)throw Error('Invalid run accounting');
  this.#db.exec('BEGIN IMMEDIATE');
  try{
   const reservation=this.#db.prepare("SELECT tenant,bytes FROM api_run_reservations WHERE id=? AND state='RESERVED'").get(reservationId);
   if(!reservation||bytes>reservation.bytes)throw Error('Reservation unavailable or exceeded');
   this.bind('run',runId,reservation.tenant);
   this.#db.prepare("UPDATE api_run_reservations SET state='COMPLETE',bytes=? WHERE id=?").run(bytes,reservationId);
   this.#db.exec('COMMIT');
  }catch(e){this.#db.exec('ROLLBACK');throw e;}
 }
 close(){this.#db.close();}
}
