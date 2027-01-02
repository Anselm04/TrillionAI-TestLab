import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign} from 'node:crypto';
import {chmod,copyFile,mkdir,mkdtemp,readFile,rm,symlink,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawn,spawnSync} from 'node:child_process';
import {DatabaseSync} from 'node:sqlite';
import {RackCoordinator} from '../src/rack-coordinator.js';
import {MobileJobs} from '../src/mobile-jobs.js';
import {ApiResources} from '../src/api-resources.js';
import {inventoryAccountRetention} from '../src/retention-inventory.js';
import {cancellationReviewed} from '../src/mobile-cancellation-review.js';
import {rackMaintenancePayload,performOfflineRackMaintenance} from '../src/offline-rack-maintenance.js';

const pem=key=>key.export({type:'spki',format:'pem'});
async function fixture(t,{cancel=true,failCleanup=false,managed=false}={}){
 const root=await mkdtemp(join(tmpdir(),'rack-maintenance-'));
 const workspaceRoot=join(root,'workspace');await mkdir(workspaceRoot);
 const rackDatabase=join(root,'rack.sqlite'),jobsDatabase=join(root,'jobs.sqlite');
 const operator=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519');
 const worker=generateKeyPairSync('ed25519'),workerReviewer=generateKeyPairSync('ed25519');
 let now=Date.now(),opened=[],closed=false;
 const clock=()=>now;
 const owner={tenantId:'private-tenant',userId:'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',local:false,
  aal2:true,sessionSha256:'a'.repeat(64),expiresAt:now+600000,projects:['private-project'],permissions:['mobile:read','mobile:submit']};
 const jobOptions={clock,profiles:[{id:'smoke',platform:'ios',buildSha256:'a'.repeat(64),flowSha256:'b'.repeat(64),
   ...(managed?{tenantId:owner.tenantId,project:owner.projects[0]}:{})}],
  workerPublicKey:worker.publicKey,reviewerPublicKey:workerReviewer.publicKey,issueChallenge:async expected=>expected,
  ...(managed?{managed:{mayDispatch:async()=>true}}:{})};
 const openRack=()=>{const rack=new RackCoordinator(rackDatabase,{clock});opened.push(rack);return rack;};
 const openJobs=()=>{const jobs=new MobileJobs(jobsDatabase,jobOptions);opened.push(jobs);return jobs;};
 const stop=()=>{for(const store of opened.splice(0))store.close();};
 t.after(async()=>{if(!closed)stop();await rm(root,{recursive:true,force:true});closed=true;});
 const rack=openRack(),jobs=openJobs();
 rack.heartbeatHost('mac-host',[{id:'iphone',platform:'ios',ready:true},{id:'spare',platform:'ios',ready:true}]);
 const approval=managed?{profileId:'smoke',definitionSha256:jobs.managedCatalog(owner).profiles[0].definitionSha256,requestId:'a'.repeat(32)}:null;
 const submitted=managed?jobs.submitManaged(owner,approval):jobs.submit('smoke');
 const job=managed?await jobs.poll({host:'mac-host',platform:'ios'}):jobs.claim({host:'mac-host',platform:'ios'});
 assert.equal(job.jobId,submitted.jobId);
 const lease=await jobs.allocate(job,rack,new Map([['iphone','ios'],['spare','ios']]));
 assert.equal(lease.deviceId,'iphone');
 if(cancel)assert.equal((managed?jobs.cancelManaged(owner,job.jobId):jobs.cancel(job.jobId)).state,'CANCEL_REQUESTED');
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
 return {root,options,operator,reviewer,openRack,openJobs,stop,job,lease,signed,advance:ms=>now+=ms,cli,owner,approval};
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
 // SQLite nonblocking lock upgrades can reject both simultaneous callers;
 // that conservative outcome still requires one successful serialized retry.
 assert.ok(reports.filter(r=>r.code===0).length<=1,JSON.stringify(reports));
 if(reports.every(r=>r.code!==0)){
  assert.ok(reports.every(r=>/coordinator must be stopped|inactive stores/.test(r.stderr)),JSON.stringify(reports));
  assert.equal((await run()).code,0);
 }
 assert.equal((await run()).code,1);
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

const confirm=(f,challenge,changes={})=>performOfflineRackMaintenance({...f.options,action:'CONFIRM_CANCELLATION',
 jobId:f.job.jobId,challengeId:challenge.challengeId,...changes});

test('consumed rack maintenance finalizes only the original customer cancellation; later fence and queue evidence remain isolated',async t=>{
 const f=await fixture(t,{managed:true,failCleanup:true});
 const challenge=await issue(f);
 await assert.rejects(confirm(f,challenge),/Consumed/);
 assert.equal((await recover(f,f.signed(challenge))).status,'RECOVERY_REVIEWED');
 const oldRack=await readFile(f.options.rackDatabase);
 const jobs=f.openJobs();
 assert.equal(jobs.getManaged(f.owner,f.job.jobId).state,'CANCEL_REQUESTED');
 f.stop();
 f.advance(600001); // historical consumed receipt remains valid after challenge expiry
 const rack=f.openRack();
 rack.heartbeatHost('mac-host',[{id:'iphone',platform:'ios',ready:true}]);
 const next=rack.claim({host:'mac-host',platform:'ios',jobId:'later-unrelated-rack-job'});
 assert.ok(next.fence>f.lease.fence);f.stop();
 const laterRack=await readFile(f.options.rackDatabase);
 assert.notDeepEqual(laterRack,oldRack);
 const confirmed=await confirm(f,challenge);
 assert.deepEqual(confirmed,{status:'CANCELLED_CONFIRMED',jobId:f.job.jobId,productionReady:false,deploymentAuthorized:false,replayed:false});
 assert.deepEqual(await readFile(f.options.rackDatabase),laterRack);
 const stable=await readFile(f.options.jobsDatabase);
 const repeated=await confirm(f,challenge);
 assert.equal(repeated.replayed,true);
 assert.deepEqual(await readFile(f.options.jobsDatabase),stable);
 const queue=f.openJobs();
 const owner={...f.owner,expiresAt:Date.now()+900000};
 const status=queue.getManaged(owner,f.job.jobId);
 assert.deepEqual(status.result,cancellationReviewed);
 assert.equal(status.state,'CANCELLED_CONFIRMED');
 assert.equal(queue.getManaged({...owner,userId:'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'},f.job.jobId),null);
 assert.equal(queue.getManaged({...owner,tenantId:'another-tenant'},f.job.jobId),null);
 assert.doesNotMatch(JSON.stringify(status),/iphone|mac-host|evidenceSha256|receiptSha256|private-tenant|private-project/);
 assert.equal(queue.finish({...f.job,result:{status:'EVIDENCE_REVIEWED',rackReleased:true}}),false);
 assert.equal(queue.getManaged(owner,f.job.jobId).state,'CANCELLED_CONFIRMED');
 const audit=new DatabaseSync(f.options.jobsDatabase);
 try{audit.prepare('DELETE FROM mobile_cancellation_reviews WHERE job_id=?').run(f.job.jobId);}
 finally{audit.close();}
 assert.equal(queue.getManaged(owner,f.job.jobId).state,'BLOCKED');
});

test('cancellation confirmation rejects substituted job, changed signature, removed or rolled-back fence and transaction failure',async t=>{
 const f=await fixture(t);
 const challenge=await issue(f);await recover(f,f.signed(challenge));
 await assert.rejects(confirm(f,challenge,{jobId:'another-job'}),/dispatch binding unavailable/);
 await assert.rejects(confirm(f,challenge,{operatorKey:generateKeyPairSync('ed25519').publicKey}),/signature/);
 const rack=new DatabaseSync(f.options.rackDatabase);
 let original;
 try{
  original=rack.prepare('SELECT operator_signature FROM rack_maintenance WHERE challenge_id=?').get(challenge.challengeId).operator_signature;
  rack.prepare("UPDATE rack_maintenance SET operator_signature=? WHERE challenge_id=?").run('A'.repeat(86)+'==',challenge.challengeId);
 }finally{rack.close();}
 await assert.rejects(confirm(f,challenge),/signature/);
 const repairedRack=new DatabaseSync(f.options.rackDatabase);
 try{
  repairedRack.prepare('UPDATE rack_maintenance SET operator_signature=? WHERE challenge_id=?').run(original,challenge.challengeId);
  repairedRack.prepare("UPDATE rack_devices SET fence=? WHERE id='iphone'").run(f.lease.fence);
 }finally{repairedRack.close();}
 await assert.rejects(confirm(f,challenge),/rolled back/);
 const restoredRack=new DatabaseSync(f.options.rackDatabase);
 try{restoredRack.prepare("UPDATE rack_devices SET fence=? WHERE id='iphone'").run(f.lease.fence+1);}
 finally{restoredRack.close();}
 const jobs=new DatabaseSync(f.options.jobsDatabase);
 try{
  jobs.exec("CREATE TRIGGER fail_confirmation BEFORE UPDATE OF state ON mobile_jobs WHEN NEW.state='CANCELLED_CONFIRMED' BEGIN SELECT RAISE(ABORT,'fixture confirmation failure'); END;");
 }finally{jobs.close();}
 await assert.rejects(confirm(f,challenge),/fixture confirmation failure/);
 const read=new DatabaseSync(f.options.jobsDatabase);
 try{
  assert.equal(read.prepare('SELECT state FROM mobile_jobs WHERE id=?').get(f.job.jobId).state,'CANCEL_REQUESTED');
  assert.equal(read.prepare('SELECT count(*) AS n FROM mobile_cancellation_reviews').get().n,0);
  read.exec('DROP TRIGGER fail_confirmation');
 }finally{read.close();}
 const success=await f.cli({action:'CONFIRM_CANCELLATION',jobId:f.job.jobId,challengeId:challenge.challengeId});
 assert.equal(success.status,0,success.stderr);
 assert.equal(JSON.parse(success.stdout).status,'CANCELLED_CONFIRMED');
});

test('confirmed cancellation remains tenant custody on inactive inventory; missing queue review refuses retention binding',async t=>{
 const f=await fixture(t,{managed:true});
 const challenge=await issue(f);await recover(f,f.signed(challenge));await confirm(f,challenge);
 const apiPath=join(f.root,'api.sqlite'),copyPath=join(f.root,'queue-copy.sqlite');
 const api=new ApiResources(apiPath);
 try{api.bind('mobile',f.job.jobId,f.owner.tenantId);}finally{api.close();}
 await copyFile(f.options.jobsDatabase,copyPath);
 await chmod(copyPath,0o600);await chmod(apiPath,0o600);
 const options={tenantId:f.owner.tenantId,subjectId:f.owner.userId,workspaceRoot:f.options.workspaceRoot,stores:{api:apiPath,mobile:copyPath}};
 const inventory=await inventoryAccountRetention(options);
 assert.deepEqual(inventory.stores.mobile.subjectJobs,[{state:'CANCELLED_CONFIRMED',count:1}]);
 assert.equal(inventory.stores.mobile.subjectCustodyHolds,1);
 assert.equal(inventory.deletionAuthorized,false);
 assert.doesNotMatch(JSON.stringify(inventory),/iphone|mac-host|private-tenant|private-project/);
 const db=new DatabaseSync(copyPath);
 try{db.exec('DELETE FROM mobile_cancellation_reviews');}
 finally{db.close();}
 await assert.rejects(inventoryAccountRetention(options),/managed mobile custody|mobile retention inventory unavailable/i);
});
