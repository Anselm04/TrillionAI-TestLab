import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign} from 'node:crypto';
import {chmod,mkdir,mkdtemp,readFile,rm,symlink,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawn,spawnSync} from 'node:child_process';
import {DatabaseSync} from 'node:sqlite';
import {RackCoordinator} from '../src/rack-coordinator.js';
import {MobileJobs} from '../src/mobile-jobs.js';
import {rackMaintenancePayload,performOfflineRackMaintenance} from '../src/offline-rack-maintenance.js';

const pem=key=>key.export({type:'spki',format:'pem'});
async function fixture(t,{cancel=true,failCleanup=false}={}){
 const root=await mkdtemp(join(tmpdir(),'rack-maintenance-'));
 const workspaceRoot=join(root,'workspace');await mkdir(workspaceRoot);
 const rackDatabase=join(root,'rack.sqlite'),jobsDatabase=join(root,'jobs.sqlite');
 const operator=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519');
 const worker=generateKeyPairSync('ed25519'),workerReviewer=generateKeyPairSync('ed25519');
 let now=Date.now(),opened=[],closed=false;
 const clock=()=>now;
 const jobOptions={clock,profiles:[{id:'smoke',platform:'ios',buildSha256:'a'.repeat(64),flowSha256:'b'.repeat(64)}],
  workerPublicKey:worker.publicKey,reviewerPublicKey:workerReviewer.publicKey,issueChallenge:async expected=>expected};
 const openRack=()=>{const rack=new RackCoordinator(rackDatabase,{clock});opened.push(rack);return rack;};
 const openJobs=()=>{const jobs=new MobileJobs(jobsDatabase,jobOptions);opened.push(jobs);return jobs;};
 const stop=()=>{for(const store of opened.splice(0))store.close();};
 t.after(async()=>{if(!closed)stop();await rm(root,{recursive:true,force:true});closed=true;});
 const rack=openRack(),jobs=openJobs();
 rack.heartbeatHost('mac-host',[{id:'iphone',platform:'ios',ready:true},{id:'spare',platform:'ios',ready:true}]);
 const submitted=jobs.submit('smoke'),job=jobs.claim({host:'mac-host',platform:'ios'});
 assert.equal(job.jobId,submitted.jobId);
 const lease=await jobs.allocate(job,rack,new Map([['iphone','ios'],['spare','ios']]));
 assert.equal(lease.deviceId,'iphone');
 if(cancel)assert.equal(jobs.cancel(job.jobId).state,'CANCEL_REQUESTED');
 if(failCleanup)assert.equal(rack.finish({...lease,cleanupVerified:false}),true);
 else rack.heartbeatHost('mac-host',[{id:'spare',platform:'ios',ready:true}]);
 assert.equal(rack.inventory().find(d=>d.id==='iphone').state,'QUARANTINED');
 const options={rackDatabase,jobsDatabase,workspaceRoot,deviceId:'iphone',
  operatorKey:operator.publicKey,reviewerKey:reviewer.publicKey,clock};
 stop();
 for(const path of [rackDatabase,jobsDatabase])await chmod(path,0o600);
 function signed(challenge,changes={},keys={operator,reviewer}){
  const proof={schemaVersion:1,challengeId:challenge.challengeId,scopeSha256:challenge.scopeSha256,
   observedAt:now,evidenceSha256:'c'.repeat(64),hostStopped:true,cleanupVerified:true,deviceResetVerified:true,...changes};
  const payload=rackMaintenancePayload(proof);
  return {proof,operatorSignature:sign(null,payload,keys.operator.privateKey).toString('base64'),
   reviewerSignature:sign(null,payload,keys.reviewer.privateKey).toString('base64')};
 }
 const cli=async (request, file='maintenance.json')=>{
  const path=join(root,file);
  await writeFile(path,JSON.stringify({rackDatabase,jobsDatabase,workspaceRoot,deviceId:'iphone',
   operatorPublicKeyPem:pem(operator.publicKey),reviewerPublicKeyPem:pem(reviewer.publicKey),...request}),{mode:0o600});
  return spawnSync(process.execPath,[new URL('../../scripts/testlab-rack-maintenance.mjs',import.meta.url).pathname,path],
   {encoding:'utf8',timeout:5000});
 };
 return {root,options,operator,reviewer,openRack,openJobs,stop,job,lease,signed,advance:ms=>now+=ms,cli};
}
const issue=(f,changes={})=>performOfflineRackMaintenance({...f.options,action:'ISSUE',...changes});
const recover=(f,evidence,changes={})=>performOfflineRackMaintenance({...f.options,action:'RECOVER',evidence,...changes});

test('offline independently signed rack maintenance returns only a quarantined fence to idle; fresh readiness and stale lease fencing survive reopen',async t=>{
 const f=await fixture(t);
 const before=await readFile(f.options.jobsDatabase);
 const challenge=await issue(f);
 assert.equal(challenge.fence,f.lease.fence);
 assert.equal(challenge.priorJob,f.job.jobId);
 assert.equal(challenge.host,'mac-host');assert.equal(challenge.platform,'ios');
 assert.doesNotMatch(JSON.stringify(challenge),new RegExp(f.lease.token));
 const evidence=f.signed(challenge);
 const recovered=await recover(f,evidence);
 assert.deepEqual(recovered,{status:'RECOVERY_REVIEWED',deviceId:'iphone',fence:f.lease.fence+1,
  requiresFreshHostInventory:true,physicalAcceptance:false,productionReady:false,deploymentAuthorized:false});
 assert.deepEqual(await readFile(f.options.jobsDatabase),before);
 const rack=f.openRack();
 const device=rack.inventory().find(d=>d.id==='iphone');
 assert.equal(device.state,'IDLE');assert.equal(device.available,false);
 // Another already ready device remains usable; restrict to this device
 // during fresh-heartbeat check.
 const spare=rack.claim({host:'mac-host',platform:'ios',jobId:'spare-job'});
 assert.equal(spare.deviceId,'spare');
 assert.equal(rack.claim({host:'mac-host',platform:'ios',jobId:'new'}),null);
 assert.equal(rack.finish({...f.lease,cleanupVerified:true}),false);
 rack.heartbeatHost('mac-host',[{id:'iphone',platform:'ios',ready:true},{id:'spare',platform:'ios',ready:true}]);
 const next=rack.claim({host:'mac-host',platform:'ios',jobId:'new'});
 assert.equal(next.deviceId,'iphone');assert.ok(next.fence>recovered.fence);
 assert.equal(rack.finish({...f.lease,cleanupVerified:true}),false);
 assert.ok(rack.active({host:'mac-host',jobId:'new'},'iphone',next.fence));
 const jobs=f.openJobs();
 assert.equal(jobs.get(f.job.jobId).state,'CANCEL_REQUESTED');
 assert.equal(jobs.finish({host:f.job.host,jobId:f.job.jobId,token:f.job.token,result:{status:'EVIDENCE_REVIEWED'}}),false);
 f.stop();
 const db=new DatabaseSync(f.options.rackDatabase,{readOnly:true});
 try{
  const row=db.prepare('SELECT consumed,proof,operator_signature,reviewer_signature,recovered_fence FROM rack_maintenance WHERE challenge_id=?').get(challenge.challengeId);
  assert.equal(row.consumed,1);assert.deepEqual(JSON.parse(row.proof),evidence.proof);
  assert.equal(row.operator_signature,evidence.operatorSignature);assert.equal(row.reviewer_signature,evidence.reviewerSignature);
  assert.equal(row.recovered_fence,recovered.fence);
 }finally{db.close();}
 await assert.rejects(recover(f,evidence),/quarantined|unavailable/);
});

test('expired, forged, wrong-scope and changed-fence observations refuse recovery without making the device available',async t=>{
 const f=await fixture(t,{failCleanup:true});
 const challenge=await issue(f,{ttlMs:1000});
 assert.equal(challenge.priorJob,null);
 const evidence=f.signed(challenge);
 const foreign=generateKeyPairSync('ed25519');
 await assert.rejects(recover(f,f.signed(challenge,{}, {operator:f.operator,reviewer:foreign})),/signature/);
 await assert.rejects(recover(f,{...evidence,proof:{...evidence.proof,evidenceSha256:'d'.repeat(64)}}),/signature/);
 await assert.rejects(recover(f,evidence,{reviewerKey:f.operator.publicKey}),/Distinct/);
 assert.throws(()=>f.signed(challenge,{deviceResetVerified:false}),/Complete/);
 assert.throws(()=>f.signed(challenge,{hostStopped:false}),/Complete/);
 await assert.rejects(recover(f,f.signed(challenge,{scopeSha256:'e'.repeat(64)})),/unavailable/);
 f.advance(1000);
 await assert.rejects(recover(f,evidence),/expired/);
 const second=await issue(f);
 const sibling=await issue(f);
 const stale=f.signed(sibling);
 assert.ok(await recover(f,f.signed(second)));
 const rack=f.openRack();rack.heartbeatHost('mac-host',[{id:'iphone',platform:'ios',ready:true}]);
 const next=rack.claim({host:'mac-host',platform:'ios',jobId:'new-rack-job'});assert.ok(next);
 assert.equal(rack.finish({...next,cleanupVerified:false}),true);
 f.stop();
 await assert.rejects(recover(f,evidence),/expired|scope|unavailable/);
 await assert.rejects(recover(f,stale),/scope changed/);
 assert.equal(f.openRack().inventory().find(d=>d.id==='iphone').state,'QUARANTINED');
});

test('offline maintenance refuses running jobs and active coordinator ownership; restart retains blocked job for later independent review',async t=>{
 const f=await fixture(t,{cancel:false});
 await assert.rejects(issue(f),/Resolve running mobile jobs/);
 const jobs=f.openJobs();assert.equal(jobs.get(f.job.jobId).state,'BLOCKED');
 const attempt=await f.cli({action:'ISSUE'});
 assert.equal(attempt.status,1);assert.match(attempt.stderr,/coordinator must be stopped|inactive stores without sidecars/);
 f.stop();
 const challenge=await issue(f);
 const evidence=f.signed(challenge);
 assert.equal((await recover(f,evidence)).status,'RECOVERY_REVIEWED');
});

test('protected CLI performs signed maintenance without starting hardware and rejects replay, public configuration and sidecar aliases',async t=>{
 const f=await fixture(t);
 const issueResult=await f.cli({action:'ISSUE'});
 assert.equal(issueResult.status,0,issueResult.stderr);
 const challenge=JSON.parse(issueResult.stdout);
 const receipt=f.signed(challenge,{observedAt:Date.now()});
 const restored=await f.cli({action:'RECOVER',evidence:receipt});
 assert.equal(restored.status,0,restored.stderr);
 assert.equal(JSON.parse(restored.stdout).requiresFreshHostInventory,true);
 const replay=await f.cli({action:'RECOVER',evidence:receipt});
 assert.equal(replay.status,1);assert.equal(replay.stdout,'');
 await chmod(join(f.root,'maintenance.json'),0o644);
 const unprotected=spawnSync(process.execPath,[new URL('../../scripts/testlab-rack-maintenance.mjs',import.meta.url).pathname,
  join(f.root,'maintenance.json')],{encoding:'utf8'});
 assert.equal(unprotected.status,1);assert.match(unprotected.stderr,/Private/);
 await symlink(f.options.jobsDatabase,f.options.rackDatabase+'-wal');
 await assert.rejects(issue(f),/inactive stores without sidecars/);
 await assert.rejects(issue(f,{jobsDatabase:f.options.rackDatabase}),/Separate/);
});

test('two independent offline maintenance processes cannot both consume the same signed challenge',async t=>{
 const f=await fixture(t);
 const result=await f.cli({action:'ISSUE'});
 assert.equal(result.status,0,result.stderr);
 const challenge=JSON.parse(result.stdout),receipt=f.signed(challenge,{observedAt:Date.now()});
 const path=join(f.root,'race.json');
 await writeFile(path,JSON.stringify({action:'RECOVER',rackDatabase:f.options.rackDatabase,jobsDatabase:f.options.jobsDatabase,
  workspaceRoot:f.options.workspaceRoot,deviceId:'iphone',operatorPublicKeyPem:pem(f.operator.publicKey),
  reviewerPublicKeyPem:pem(f.reviewer.publicKey),evidence:receipt}),{mode:0o600});
 const cli=new URL('../../scripts/testlab-rack-maintenance.mjs',import.meta.url).pathname;
 const run=()=>new Promise((resolve,reject)=>{
  const child=spawn(process.execPath,[cli,path],{stdio:['ignore','pipe','pipe']});
  let stdout='',stderr='';
  child.stdout.on('data',part=>stdout+=part);child.stderr.on('data',part=>stderr+=part);
  child.on('error',reject);child.on('close',code=>resolve({code,stdout,stderr}));
 });
 const reports=await Promise.all([run(),run()]);
 assert.deepEqual(reports.map(r=>r.code).sort(),[0,1],JSON.stringify(reports));
 for(const r of reports.filter(r=>r.code!==0))assert.equal(r.stdout,'');
 const rack=f.openRack(),device=rack.inventory().find(d=>d.id==='iphone');
 assert.equal(device.state,'IDLE');assert.equal(device.available,false);
 f.stop();
 const db=new DatabaseSync(f.options.rackDatabase,{readOnly:true});
 try{assert.equal(db.prepare('SELECT count(*) AS n FROM rack_maintenance WHERE consumed=1').get().n,1);
  assert.equal(db.prepare("SELECT fence FROM rack_devices WHERE id='iphone'").get().fence,f.lease.fence+1);
 }finally{db.close();}
});

test('an orphaned dispatch or contradictory queue token cannot authorize quarantine maintenance',async t=>{
 const f=await fixture(t,{failCleanup:true});
 const challenge=await issue(f);
 const db=new DatabaseSync(f.options.jobsDatabase);
 try{
  db.prepare("UPDATE mobile_jobs SET token='contradictory-token' WHERE id=?").run(f.job.jobId);
 }finally{db.close();}
 await assert.rejects(recover(f,f.signed(challenge)),/queue binding unresolved/);
 const retry=new DatabaseSync(f.options.jobsDatabase);
 try{
  retry.prepare('UPDATE mobile_jobs SET token=NULL WHERE id=?').run(f.job.jobId);
  retry.prepare('DELETE FROM mobile_jobs WHERE id=?').run(f.job.jobId);
 }finally{retry.close();}
 await assert.rejects(issue(f),/dispatch ownership unavailable/);
 assert.equal(f.openRack().inventory().find(d=>d.id==='iphone').state,'QUARANTINED');
});
