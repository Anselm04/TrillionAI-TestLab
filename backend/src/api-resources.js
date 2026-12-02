import {DatabaseSync} from 'node:sqlite';
import {isAbsolute} from 'node:path';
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
   CREATE TABLE IF NOT EXISTS api_limits(tenant TEXT PRIMARY KEY,window INTEGER NOT NULL,count INTEGER NOT NULL);`);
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
 close(){this.#db.close();}
}
