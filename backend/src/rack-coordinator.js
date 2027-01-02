import {DatabaseSync} from 'node:sqlite';
import {randomUUID} from 'node:crypto';
const id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$/;
const valid=x=>typeof x==='string'&&id.test(x);
const platforms=['android','ios'];
const maxFence=Number.MAX_SAFE_INTEGER;
const validFence=value=>Number.isSafeInteger(value)&&value>0;
const idleReady=`d.state='IDLE' AND d.token IS NULL AND d.job IS NULL AND d.expires IS NULL
 AND typeof(d.fence)='integer' AND d.fence>=0 AND d.fence<${maxFence}
 AND typeof(d.seen)='integer' AND d.seen>? AND typeof(h.expires)='integer' AND h.expires>?`;
function allowedIds(allowed,platform){
 if(allowed===undefined)return null; // trusted in-process operator, no transport policy
 if(!(allowed instanceof Map)||allowed.size>500)throw Error('Invalid rack allowlist');
 const result=[];
 for(const [device,kind] of allowed){
  if(!valid(device)||!platforms.includes(kind))throw Error('Invalid rack allowlist');
  if(kind===platform)result.push(device);
 }
 return result;
}
// Single authoritative coordinator database on local disk, not shared over NFS.
// Host identity must be authenticated by the transport before calling this API.
export class RackCoordinator{
 #db;#clock;
 constructor(path,{clock=Date.now}={}){
  if(typeof path!=='string'||!path||path===':memory:')throw Error('Persistent coordinator required');
  this.#clock=clock;this.#db=new DatabaseSync(path);
  this.#db.exec(`PRAGMA busy_timeout=5000;
  CREATE TABLE IF NOT EXISTS rack_hosts(id TEXT PRIMARY KEY,expires INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS rack_devices(id TEXT PRIMARY KEY,host TEXT NOT NULL,platform TEXT NOT NULL,state TEXT NOT NULL,seen INTEGER NOT NULL,fence INTEGER NOT NULL DEFAULT 0,token TEXT,job TEXT,expires INTEGER);
  CREATE UNIQUE INDEX IF NOT EXISTS rack_active_job ON rack_devices(job) WHERE job IS NOT NULL;
  CREATE INDEX IF NOT EXISTS rack_claim_candidates ON rack_devices(host,platform,state,id);`);
 }
 #tx(fn){this.#db.exec('BEGIN IMMEDIATE');try{const r=fn();this.#db.exec('COMMIT');return r;}catch(e){this.#db.exec('ROLLBACK');throw e;}}
 #now(){
  const now=this.#clock();
  if(!Number.isSafeInteger(now)||now<0||!Number.isSafeInteger(now+300000))throw Error('Invalid rack clock');
  return now;
 }
 #expire(now){
  // A lease without fresh host AND device inventory, or its original
  // intact lease binding, is uncertain. Never release it automatically.
  this.#db.prepare(`UPDATE rack_devices SET state='QUARANTINED' WHERE state='LEASED' AND (
   typeof(expires)<>'integer' OR expires<=? OR typeof(seen)<>'integer' OR seen<=? OR
   typeof(fence)<>'integer' OR fence<1 OR fence>${maxFence} OR
   typeof(token)<>'text' OR token='' OR typeof(job)<>'text' OR job='' OR
   NOT EXISTS(SELECT 1 FROM rack_hosts h WHERE h.id=rack_devices.host AND typeof(h.expires)='integer' AND h.expires>?)
  )`).run(now,now,now);
 }
 #candidate(host,platform,now,allow){
  if(allow?.length===0)return null;
  const filter=allow===null?'':` AND d.id IN (${allow.map(()=>'?').join(',')})`;
  return this.#db.prepare(`SELECT d.id,d.fence FROM rack_devices d JOIN rack_hosts h ON h.id=d.host
   WHERE d.host=? AND d.platform=? AND ${idleReady}${filter} ORDER BY d.id LIMIT 1`)
   .get(host,platform,now,now,...(allow??[]))??null;
 }
 // Poll readiness and claim share exactly the same owner/platform/allowlist
 // predicate. A stale removed device cannot prevent a later approved one
 // being chosen, nor make the queue consume a job with no eligible device.
 hasAvailable({host,platform,allowed}){
  if(!valid(host)||!platforms.includes(platform))throw Error('Invalid rack availability request');
  const allow=allowedIds(allowed,platform);
  return this.#tx(()=>{const now=this.#now();this.#expire(now);return this.#candidate(host,platform,now,allow)!==null;});
 }
 heartbeatHost(host,devices,{ttlMs=30000}={}){
  if(!valid(host)||!Array.isArray(devices)||devices.length>500||!Number.isSafeInteger(ttlMs)||ttlMs<1000||ttlMs>120000)throw Error('Invalid host inventory');
  const seen=new Set();
  for(const d of devices){if(!valid(d?.id)||!['android','ios'].includes(d.platform)||typeof d.ready!=='boolean'||seen.has(d.id))throw Error('Invalid device inventory');seen.add(d.id);}
  return this.#tx(()=>{
   const now=this.#now();this.#expire(now);
   this.#db.prepare('INSERT INTO rack_hosts VALUES (?,?) ON CONFLICT(id) DO UPDATE SET expires=excluded.expires').run(host,now+ttlMs);
   this.#db.prepare('UPDATE rack_devices SET seen=0 WHERE host=?').run(host);
   for(const d of devices){
    const old=this.#db.prepare('SELECT host,platform FROM rack_devices WHERE id=?').get(d.id);
    if(old&&(old.host!==host||old.platform!==d.platform))throw Error('Device ownership conflict');
    this.#db.prepare("INSERT INTO rack_devices(id,host,platform,state,seen) VALUES (?,?,?,'IDLE',?) ON CONFLICT(id) DO UPDATE SET seen=excluded.seen").run(d.id,host,d.platform,d.ready?now+ttlMs:0);
   }
   this.#db.prepare("UPDATE rack_devices SET state='QUARANTINED' WHERE host=? AND state='LEASED' AND seen<=?").run(host,now);
   return true;
  });
 }
 claim({host,platform,jobId,ttlMs=60000,allowed}){
  if(!valid(host)||!valid(jobId)||!platforms.includes(platform)||!Number.isSafeInteger(ttlMs)||ttlMs<1000||ttlMs>300000)throw Error('Invalid claim');
  const allow=allowedIds(allowed,platform);
  return this.#tx(()=>{
   const now=this.#now();this.#expire(now);
   if(this.#db.prepare('SELECT id FROM rack_devices WHERE job=?').get(jobId))return null;
   const d=this.#candidate(host,platform,now,allow);
   if(!d)return null;
   const token=randomUUID();const expiresAt=now+ttlMs;
   const row=this.#db.prepare("UPDATE rack_devices SET state='LEASED',fence=fence+1,token=?,job=?,expires=? WHERE id=? AND host=? AND platform=? AND state='IDLE' AND fence=? RETURNING fence").get(token,jobId,expiresAt,d.id,host,platform,d.fence);
   if(!row||row.fence!==d.fence+1)throw Error('Rack candidate changed during claim');
   return {host,deviceId:d.id,jobId,token,fence:row.fence,expiresAt};
  });
 }
 active({host,jobId}={},deviceId,fence){
  if(!valid(host)||!valid(jobId)||!valid(deviceId)||!validFence(fence))return false;
  return this.#tx(()=>{
   this.#expire(this.#now());
   return !!this.#db.prepare("SELECT 1 FROM rack_devices WHERE host=? AND job=? AND id=? AND fence=? AND state='LEASED'").get(host,jobId,deviceId,fence);
  });
 }
 finish({host,deviceId,token,fence,cleanupVerified}){
  if(!valid(host)||!valid(deviceId)||typeof token!=='string'||!validFence(fence))return false;
  return this.#tx(()=>{
   this.#expire(this.#now());
   const state=cleanupVerified===true?'IDLE':'QUARANTINED';
   return this.#db.prepare("UPDATE rack_devices SET state=?,token=NULL,job=NULL,expires=NULL WHERE host=? AND id=? AND token=? AND fence=? AND state='LEASED'").run(state,host,deviceId,token,fence).changes===1;
  });
 }
 inventory(){
  return this.#tx(()=>{const now=this.#now();this.#expire(now);return this.#db.prepare(`SELECT d.id,d.host,d.platform,d.state,CASE WHEN ${idleReady} THEN 1 ELSE 0 END AS available FROM rack_devices d LEFT JOIN rack_hosts h ON h.id=d.host ORDER BY d.id`).all(now,now).map(r=>({...r,available:r.available===1}));});
 }
 close(){this.#db.close();}
}
