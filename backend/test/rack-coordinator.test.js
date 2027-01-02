import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm} from 'node:fs/promises';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {DatabaseSync} from 'node:sqlite';
import {RackCoordinator} from '../src/rack-coordinator.js';
test('multi-host claims are exclusive, persistent and fail closed on heartbeat loss',async t=>{
 const dir=await mkdtemp(join(tmpdir(),'rack-'));t.after(()=>rm(dir,{recursive:true,force:true}));
 let now=1000;const path=join(dir,'rack.db'),options={clock:()=>now};
 const a=new RackCoordinator(path,options),b=new RackCoordinator(path,options);
 t.after(()=>{a.close();b.close();});
 a.heartbeatHost('mac-1',[{id:'iphone-1',platform:'ios',ready:true}]);
 b.heartbeatHost('linux-1',[{id:'android-1',platform:'android',ready:true}]);
 const lease=a.claim({host:'mac-1',platform:'ios',jobId:'job-1'});
 assert.ok(lease);assert.equal(b.claim({host:'mac-1',platform:'ios',jobId:'job-2'}),null);
 assert.equal(b.claim({host:'linux-1',platform:'android',jobId:'job-1'}),null);
 assert.equal(b.finish({...lease,host:'linux-1',cleanupVerified:true}),false);
 assert.throws(()=>b.heartbeatHost('linux-1',[{id:'iphone-1',platform:'ios',ready:true}]));
 now+=31000;
 assert.equal(a.inventory().find(x=>x.id==='iphone-1').state,'QUARANTINED');
 assert.equal(a.finish({...lease,cleanupVerified:true}),false);
 a.heartbeatHost('mac-1',[{id:'iphone-1',platform:'ios',ready:true}]);
 assert.equal(b.claim({host:'mac-1',platform:'ios',jobId:'job-3'}),null);
});
test('verified completion releases device; missing inventory quarantines active work',async t=>{
 const dir=await mkdtemp(join(tmpdir(),'rack-'));const a=new RackCoordinator(join(dir,'rack.db'));t.after(async()=>{a.close();await rm(dir,{recursive:true,force:true});});
 const devices=[{id:'phone',platform:'android',ready:true}];
 a.heartbeatHost('host',devices);
 const l=a.claim({host:'host',platform:'android',jobId:'first'});
 assert.equal(a.finish({...l,cleanupVerified:true}),true);
 const next=a.claim({host:'host',platform:'android',jobId:'second'});
 assert.ok(next.fence>l.fence);assert.equal(a.finish({...l,cleanupVerified:true}),false);
 a.heartbeatHost('host',[]);assert.equal(a.inventory()[0].state,'QUARANTINED');
});

test('current allowlist selects the first eligible ready device, not the first stale database row',async t=>{
 const dir=await mkdtemp(join(tmpdir(),'rack-allowlist-'));
 const rack=new RackCoordinator(join(dir,'rack.db'));t.after(async()=>{rack.close();await rm(dir,{recursive:true,force:true});});
 rack.heartbeatHost('host',[
  {id:'aa-removed',platform:'ios',ready:true},
  {id:'bb-not-ready',platform:'ios',ready:false},
  {id:'cc-android',platform:'android',ready:true},
  {id:'dd-allowed',platform:'ios',ready:true},
  {id:'ee-allowed',platform:'ios',ready:true}
 ]);
 rack.heartbeatHost('other',[{id:'ff-foreign',platform:'ios',ready:true}]);
 const allowed=new Map([['bb-not-ready','ios'],['cc-android','android'],['ee-allowed','ios'],
  ['dd-allowed','ios'],['ff-foreign','ios']]);
 const first=rack.claim({host:'host',platform:'ios',jobId:'first',allowed});
 assert.equal(first?.deviceId,'dd-allowed');
 const second=rack.claim({host:'host',platform:'ios',jobId:'second',allowed});
 assert.equal(second?.deviceId,'ee-allowed');
 assert.equal(rack.claim({host:'host',platform:'ios',jobId:'third',allowed}),null);
 assert.equal(rack.inventory().find(d=>d.id==='aa-removed').state,'IDLE');
 assert.equal(rack.inventory().find(d=>d.id==='ff-foreign').state,'IDLE');
 assert.equal(rack.inventory().find(d=>d.id==='cc-android').state,'IDLE');
 assert.equal(rack.finish({...first,cleanupVerified:false}),true);
 assert.equal(rack.finish({...second,cleanupVerified:true}),true);
 const next=rack.claim({host:'host',platform:'ios',jobId:'new',allowed});
 assert.equal(next?.deviceId,'ee-allowed');
 assert.ok(next.fence>second.fence);
 assert.equal(rack.finish({...second,cleanupVerified:true}),false);
});

test('poll readiness and claim share policy, platform and integrity gates on actual SQLite rows',async t=>{
 const dir=await mkdtemp(join(tmpdir(),'rack-readiness-'));
 const path=join(dir,'rack.db');let now=1000;
 const rack=new RackCoordinator(path,{clock:()=>now});
 t.after(async()=>{rack.close();await rm(dir,{recursive:true,force:true});});
 const devices=[
  {id:'aa-old-token',platform:'ios',ready:true},
  {id:'bb-exhausted-fence',platform:'ios',ready:true},
  {id:'cc-invalid-seen',platform:'ios',ready:true},
  {id:'dd-ready',platform:'ios',ready:true},
  {id:'ee-droid',platform:'android',ready:true}
 ];
 rack.heartbeatHost('host',devices,{ttlMs:1000});
 const db=new DatabaseSync(path);
 try{
  db.prepare("UPDATE rack_devices SET token='old-token' WHERE id='aa-old-token'").run();
  db.prepare('UPDATE rack_devices SET fence=? WHERE id=?').run(Number.MAX_SAFE_INTEGER,'bb-exhausted-fence');
  db.prepare("UPDATE rack_devices SET seen='invalid' WHERE id='cc-invalid-seen'").run();
 }finally{db.close();}
 const query={host:'host',platform:'ios',allowed:new Map(devices.map(d=>[d.id,d.platform]))};
 assert.equal(rack.hasAvailable(query),true);
 assert.equal(rack.hasAvailable({...query,allowed:new Map()}),false);
 for(const allowed of [null,{},new Map([['bad/id','ios']]),new Map([['dd-ready','unknown']]),
  new Map(Array.from({length:501},(_,i)=>['device-'+i,'ios']))]){
  assert.throws(()=>rack.hasAvailable({...query,allowed}),/allowlist/);
  assert.throws(()=>rack.claim({...query,allowed,jobId:'invalid'}),/allowlist/);
 }
 const observed=rack.inventory();
 for(const candidate of ['aa-old-token','bb-exhausted-fence','cc-invalid-seen'])
  assert.equal(observed.find(d=>d.id===candidate).available,false);
 const current=rack.claim({...query,jobId:'good'});
 assert.equal(current?.deviceId,'dd-ready');
 assert.equal(rack.hasAvailable(query),false);
 assert.equal(rack.claim({...query,jobId:'other'}),null);
 assert.equal(rack.finish({...current,cleanupVerified:true}),true);
 assert.equal(rack.hasAvailable(query),true);
 now+=1000;
 assert.equal(rack.hasAvailable(query),false);
 assert.equal(rack.claim({...query,jobId:'expired'}),null);
 rack.heartbeatHost('host',[devices[3]],{ttlMs:1000});
 assert.equal(rack.hasAvailable(query),true);
 assert.equal(rack.claim({...query,jobId:'fresh'})?.deviceId,'dd-ready');
});

test('missing host, missing device readiness and incomplete leased bindings quarantine rather than authorize stale cleanup',async t=>{
 const dir=await mkdtemp(join(tmpdir(),'rack-orphan-lease-'));
 const path=join(dir,'rack.db');let now=1000;
 const rack=new RackCoordinator(path,{clock:()=>now});
 t.after(async()=>{rack.close();await rm(dir,{recursive:true,force:true});});
 const controls=[
  ["DELETE FROM rack_hosts WHERE id='host-0'",'missing host'],
  ["UPDATE rack_devices SET seen=0 WHERE id='device-1'",'missing device readiness'],
  ["UPDATE rack_devices SET expires=NULL WHERE id='device-2'",'missing expiry'],
  ["UPDATE rack_devices SET token=NULL WHERE id='device-3'",'missing token'],
  ["UPDATE rack_devices SET fence=-1 WHERE id='device-4'",'negative fence']
 ];
 for(const [index,[sql,label]] of controls.entries()){
  const host='host-'+index,deviceId='device-'+index;
  const devices=[{id:deviceId,platform:'ios',ready:true}];
  rack.heartbeatHost(host,devices);
  const lease=rack.claim({host,platform:'ios',jobId:'job-'+index});assert.ok(lease);
  const db=new DatabaseSync(path);
  try{db.exec(sql);}finally{db.close();}
  assert.equal(rack.active({host,jobId:lease.jobId},deviceId,lease.fence),false,label);
  const row=rack.inventory().find(d=>d.id===deviceId);
  assert.equal(row?.state,'QUARANTINED',label);
  assert.equal(row.available,false,label);
  assert.equal(rack.finish({...lease,cleanupVerified:true}),false,label);
  rack.heartbeatHost(host,devices);
  assert.equal(rack.hasAvailable({host,platform:'ios'}),false,label);
  assert.equal(rack.claim({host,platform:'ios',jobId:'retry-'+index}),null,label);
 }
});
