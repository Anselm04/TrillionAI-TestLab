import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID,randomBytes} from 'node:crypto';
import {spawn,spawnSync} from 'node:child_process';
import {once} from 'node:events';
import {DatabaseSync} from 'node:sqlite';
import {createServer} from 'node:https';
import {link,mkdir,mkdtemp,readFile,rename,rm,symlink,writeFile} from 'node:fs/promises';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {fileURLToPath} from 'node:url';
import {ApiResources,managedRackRequestLimit} from '../src/api-resources.js';
import {createRackClient} from '../src/rack-transport.js';
import {createReviewerService,createReviewerClient} from '../src/reviewer-service.js';
import {runMobileWorkerOnce} from '../src/mobile-worker-loop.js';
import {mobileFixture} from './fixtures/mobile-queue.mjs';

const secret=()=>randomBytes(32).toString('hex');
const entry=fileURLToPath(new URL('../src/server.js',import.meta.url));

test('managed mobile requires explicit managed Identity, session revocation and dedicated databases',()=>{
 for(const extra of [{},{TESTLAB_AUTH_MODE:'identity',TESTLAB_API_DB:'/tmp/unconfigured.db'},
   {TESTLAB_MANAGED_MOBILE_JOBS:'yes'}]){
  const processResult=spawnSync(process.execPath,[entry],{env:{PORT:'0',TESTLAB_MANAGED_MOBILE_JOBS:'1',...extra},
   timeout:10000,encoding:'utf8'});
  assert.notEqual(processResult.status,0);
  assert.match(processResult.stderr,/Managed mobile execution requires/);
 }
});

// Local TLS account fixture plus a real API, rack client, cleanup protocol,
// signed artifact and independent reviewer. No native device is involved.
test('managed mobile HTTP enforces account and profile scope, cancellation and revocation at dispatch',{timeout:60000},async t=>{
 const root=await mkdtemp(join(tmpdir(),'managed-mobile-'));
 const workspace=join(root,'workspace');
 await mkdir(workspace);
 t.after(()=>rm(root,{recursive:true,force:true}));
 const cert=join(root,'authority.crt'),key=join(root,'authority.key');
 const created=spawnSync('/usr/bin/openssl',['req','-x509','-newkey','rsa:2048','-nodes','-keyout',key,
  '-out',cert,'-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost'],{stdio:'ignore',timeout:10000});
 assert.equal(created.status,0);
 const accepted=new Map();
 const provider=createServer({key:await readFile(key),cert:await readFile(cert)},(req,res)=>{
  const user=accepted.get(req.headers.authorization);
  if(!user||req.url!=='/auth/v1/user'||req.headers.apikey!=='public-fixture-key'){res.writeHead(401);res.end('{}');return;}
  res.writeHead(200,{'content-type':'application/json'});
  res.end(JSON.stringify({id:user,email:'mobile@example.com',email_confirmed_at:'2026-01-01',
   user_metadata:{tenantId:'tenant-b',permissions:['mobile:submit']}}));
 });
 provider.listen(0,'127.0.0.1');
 await once(provider,'listening');
 t.after(()=>new Promise(resolve=>provider.close(resolve)));
 const identity='https://localhost:'+provider.address().port;
 const users=Array.from({length:4},()=>randomUUID());
 function session(index,aal='aal2'){
  const timestamp=Math.floor(Date.now()/1000);
  const claims={iss:identity+'/auth/v1',aud:'authenticated',role:'authenticated',exp:timestamp+300,aal,
   sub:users[index],session_id:randomUUID(),amr:[{method:aal==='aal2'?'totp':'password',timestamp}]};
  const token='fixture.'+Buffer.from(JSON.stringify(claims)).toString('base64url')+'.fixture';
  accepted.set('Bearer '+token,users[index]);
  return token;
 }
 const owner=session(0),colleague=session(1),outsider=session(2),denied=session(3),weak=session(0,'aal1');
 const grants=users.map((userId,i)=>({userId,tenantId:i===2?'tenant-b':'tenant-a',requireMfa:false,
  projects:i===3?['other']:['project'],permissions:['mobile:submit','mobile:read']}));
 const path=join(root,'grants.json');
 async function publish(generation,grants){
  await writeFile(path+'.part',JSON.stringify({version:1,generation,grants}),{mode:0o600});
  await rename(path+'.part',path);
 }
 await publish(1,grants);
 const fixture=mobileFixture(t,root);
 const {workerPublicKey,reviewerPublicKey,profiles}=fixture.options;
 const pin=async(name,key)=>{
  const path=join(root,name);
  await writeFile(path,key.export({format:'pem',type:'spki'}),{mode:0o600});
  return path;
 };
 const schedulerToken=secret(),workerToken=secret();
 const service=createReviewerService({challenges:fixture.challenges,review:fixture.review,schedulerToken,workerToken});
 const {port}=await service.listen();
 t.after(()=>new Promise(resolve=>service.server.close(resolve)));
 const review=createReviewerClient({port,role:'worker',token:workerToken});
 const host={host:'mac',token:secret(),devices:[{id:'fixture-phone',platform:'ios'}]};
 const registered=[{...profiles[0],tenantId:'tenant-a',project:'project'},
  {...profiles[0],id:'private',tenantId:'tenant-b',project:'project'}];
 const env={PORT:'0',TESTLAB_IDENTITY_ORIGIN:identity,TESTLAB_IDENTITY_PUBLISHABLE_KEY:'public-fixture-key',
  TESTLAB_AUTH_MODE:'identity',TESTLAB_ACCESS_GRANTS_FILE:path,TESTLAB_API_DB:join(root,'api.db'),
  TESTLAB_IDENTITY_SESSION_REVOCATION:'1',TESTLAB_REPORT_ROOT:join(root,'reports'),TESTLAB_WORKSPACE_ROOT:workspace,
  TESTLAB_MANAGED_MOBILE_JOBS:'1',TESTLAB_MOBILE_TENANT_LIMIT:'1',TESTLAB_MOBILE_JOB_DB:join(root,'jobs.db'),TESTLAB_RACK_DB:join(root,'rack.db'),
  TESTLAB_MOBILE_PROFILES:JSON.stringify(registered),TESTLAB_RACK_HOSTS:JSON.stringify([host]),
  TESTLAB_RACK_PORT:'0',TESTLAB_REVIEW_PORT:String(port),TESTLAB_SCHEDULER_TOKEN:schedulerToken,
  TESTLAB_WORKER_PUBLIC_KEY:await pin('worker.pub',workerPublicKey),
  TESTLAB_REVIEWER_PUBLIC_KEY:await pin('reviewer.pub',reviewerPublicKey),NODE_EXTRA_CA_CERTS:cert};
 for(const alias of [env.TESTLAB_RACK_DB,env.TESTLAB_API_DB+'-wal',env.TESTLAB_API_DB+'.supervisor-lock-journal']){
  const invalid=spawnSync(process.execPath,[entry],{env:{...env,TESTLAB_MOBILE_JOB_DB:alias},encoding:'utf8',timeout:10000});
  assert.notEqual(invalid.status,0);
  assert.match(invalid.stderr,/Separate mobile state databases required/);
 }
 const deviceAlias=join(root,'device-link'),other=join(root,'other-device.db');
 await symlink(env.TESTLAB_MOBILE_JOB_DB+'.supervisor-lock',deviceAlias);
 await writeFile(other,'',{mode:0o600});
 await link(other,other+'.link');
 for(const file of [deviceAlias,other]){
  const invalid=spawnSync(process.execPath,[entry],{env:{...env,TESTLAB_DEVICE_DB:file,TESTLAB_DEVICE_ALLOWLIST:'one'},
   encoding:'utf8',timeout:10000});
  assert.notEqual(invalid.status,0);
  assert.match(invalid.stderr,/Private database file required/);
 }
 const child=spawn(process.execPath,[entry],{env,stdio:['ignore','pipe','pipe']});
 t.after(async()=>{
  if(child.exitCode!==null||child.signalCode!==null)return;
  child.kill('SIGTERM');
  const timer=setTimeout(()=>child.kill('SIGKILL'),3000);
  try{await once(child,'exit');}finally{clearTimeout(timer);}
 });
 const {origin,rackPort}=await new Promise((yes,no)=>{
  let output='',errors='';
  const timer=setTimeout(()=>no(Error('Startup timeout')),10000);
  child.once('exit',()=>{clearTimeout(timer);no(Error('API stopped '+errors.slice(0,250)));});
  child.stderr.on('data',b=>{errors+=b;});
  child.stdout.on('data',b=>{
   output+=b;
   const api=/http:\/\/127\.0\.0\.1:\d+/.exec(output);
   const rack=/rack listening on loopback port (\d+)/.exec(output);
   if(api&&rack){clearTimeout(timer);yes({origin:api[0],rackPort:Number(rack[1])});}
  });
 });
 const call=(url,bearer=owner,body)=>fetch(origin+url,{method:body?'POST':'GET',
  body:body?JSON.stringify(body):undefined,headers:{'content-type':'application/json',
  authorization:'Bearer '+bearer},signal:AbortSignal.timeout(8000)});
 const base='/managed-mobile-jobs';
 const catalog=base+'/profiles';
 assert.equal((await call(catalog,'forged')).status,401);
 assert.equal((await call(catalog,weak)).status,403);
 assert.equal((await call('/mobile-jobs/profiles')).status,403);
 assert.equal((await call('/mobile-jobs',owner,{profileId:'smoke'})).status,403);
 assert.equal((await (await call('/capabilities')).json()).supportsManagedMobileJobs,true);
 for(const user of [weak,denied])assert.equal((await (await call('/capabilities',user)).json()).supportsManagedMobileJobs,false);
 const list=await (await call(catalog)).json();
 assert.equal(list.scope,'MANAGED_MOBILE_PROFILES');
 assert.deepEqual(list.profiles.map(p=>p.profileId),['smoke']);
 assert.doesNotMatch(JSON.stringify(list),/tenant-|userId|workerPublicKey|sessionSha256/);
 assert.deepEqual((await (await call(catalog,outsider)).json()).profiles.map(p=>p.profileId),['private']);
 const {profileId,definitionSha256}=list.profiles[0];
 const approval={profileId,definitionSha256,requestId:randomBytes(16).toString('hex')};
 assert.equal((await call(base,owner,{...approval,tenantId:'tenant-b'})).status,400);
 assert.equal((await call(base,owner,{...approval,definitionSha256:'f'.repeat(64)})).status,409);
 assert.equal((await call(base,owner,{profileId})).status,400);
 assert.equal((await call(base,weak,approval)).status,403);
 for(const user of [outsider,denied])assert.equal((await call(base,user,approval)).status,403);
 const submit=async(body=approval)=>{
  const res=await call(base,owner,body);
  assert.equal(res.status,202);
  const job=await res.json();
  assert.equal(job.state,'QUEUED');
  assert.equal(job.definitionSha256,definitionSha256);
  return job;
 };
 const history=base+'/recent/'+definitionSha256;
 for(const user of [outsider,denied])assert.equal((await call(history,user)).status,404);
 assert.equal((await call(history,weak)).status,403);
 assert.equal((await call(history+'/extra')).status,404);
 const first=await submit();
 assert.deepEqual((await (await call(history,colleague)).json()).jobs,[]);
 assert.deepEqual((await (await call(history)).json()).jobs,[first]);
 // Simulate the API index missing a committed queue insert. Only an
 // idempotent replay by the original owner may complete the binding.
 const index=new DatabaseSync(env.TESTLAB_API_DB);
 try{
  assert.equal(index.prepare("DELETE FROM api_ownership WHERE kind='mobile' AND id=?").run(first.jobId).changes,1);
 }finally{index.close();}
 assert.equal((await call(history)).status,503);
 assert.equal((await call(base+'/'+first.jobId)).status,404);
 assert.deepEqual(await submit(),first);
 assert.deepEqual((await (await call(history)).json()).jobs,[first]);
 const excess=await call(base,colleague,{...approval,requestId:randomBytes(16).toString('hex')});
 assert.equal(excess.status,429);
 assert.equal((await excess.json()).error,'MOBILE_TENANT_LIMIT');
 const lookup=base+'/'+first.jobId;
 for(const user of [outsider,colleague]){
  assert.equal((await call(lookup,user)).status,404);
  assert.equal((await call(lookup+'/cancel',user,{})).status,404);
  for(const id of [first.jobId,randomUUID()]){
   const response=await call(base+'/'+id+'/cancel',user,{invalid:true});
   assert.equal(response.status,404);
   assert.deepEqual(await response.json(),{error:'NOT_FOUND'});
  }
 }
 assert.equal((await call(lookup+'/cancel',owner,{invalid:true})).status,400);
 assert.equal((await call('/mobile-jobs/'+first.jobId)).status,403);
 assert.equal((await (await call(lookup+'/cancel',owner,{})).json()).state,'CANCELLED');
 const client=createRackClient({...host,port:rackPort});
 const device={...host.devices[0],ready:true};
 const next=async()=>submit({...approval,requestId:randomBytes(16).toString('hex')});
 const second=await next();
 const completed=await runMobileWorkerOnce({client,platform:'ios',discover:async()=>[device],
  execute:context=>fixture.execute(context,review)});
 assert.equal(completed.status,'EVIDENCE_REVIEWED');
 assert.equal(completed.jobId,second.jobId);
 const result=await (await call(base+'/'+second.jobId)).json();
 assert.equal(result.state,'REVIEWED');
 const recent=await (await call(history)).json();
 assert.deepEqual(recent,{schemaVersion:1,scope:'MANAGED_MOBILE_RECENT',productionReady:false,
  deploymentAuthorized:false,profileId,definitionSha256,jobs:[result,await (await call(lookup)).json()]});
 assert.equal(recent.jobs[1].state,'CANCELLED');
 assert.doesNotMatch(JSON.stringify(result),/token|tenant-|sessionSha256|receipt|workerKeyId|fixture-phone/);
 const revoked=await next();
 await publish(2,grants.slice(1));
 assert.equal((await call(base+'/'+revoked.jobId)).status,403);
 await client.heartbeat([device]);
 assert.equal((await client.poll('ios')).job,null);
 await publish(3,grants);
 assert.equal((await (await call(base+'/'+revoked.jobId)).json()).state,'BLOCKED');
 const final=await next();
 assert.equal((await call('/identity/session/revoke',owner,{})).status,200);
 assert.equal((await call(base+'/'+final.jobId)).status,401);
 await client.heartbeat([device]);
 assert.equal((await client.poll('ios')).job,null);
 assert.equal((await (await call(base+'/'+final.jobId,session(0))).json()).state,'BLOCKED');
 const stopped=once(child,'exit');
 child.kill('SIGTERM');
 assert.deepEqual(await stopped,[0,null]);
 await assert.rejects(()=>client.heartbeat([device]));
 await assert.rejects(()=>call('/health'));
});

test('polling reserves cancellation and revocation slots within the hard tenant ceiling across restart',async t=>{
 const root=await mkdtemp(join(tmpdir(),'managed-mobile-budget-'));
 t.after(()=>rm(root,{recursive:true,force:true}));
 const file=join(root,'admission.db');
 let resources=new ApiResources(file);
 const admit=(method,path,tenant='tenant-one',now=1000)=>
  resources.admit(tenant,{now,limit:managedRackRequestLimit(method,path)});
 const cancel='/managed-mobile-jobs/'+randomUUID()+'/cancel',revoke='/identity/session/revoke';
 const blocked=e=>e.status===429&&e.code==='REQUEST_LIMIT';
 try{
  for(let i=0;i<48;i++)admit('GET','/managed-mobile-jobs/profiles');
  for(const [method,path] of [['GET',cancel],['POST',cancel+'?query'],['POST','/managed-mobile-jobs'],['GET',revoke]]){
   assert.throws(()=>admit(method,path),blocked);
  }
  resources.close();
  resources=new ApiResources(file);
  for(let i=0;i<10;i++)admit('POST',cancel);
  assert.throws(()=>admit('POST',cancel),blocked);
  admit('POST',revoke);
  admit('POST',revoke);
  assert.throws(()=>admit('POST',revoke),blocked);
  admit('GET','/capabilities','tenant-two');
  admit('GET','/capabilities','tenant-one',60000);
 }finally{resources.close();}
});
