import assert from 'node:assert/strict';
import {createServer} from 'node:https';
import {spawn,spawnSync} from 'node:child_process';
import {once} from 'node:events';
import {mkdir,readFile,writeFile,rm} from 'node:fs/promises';
import {dirname,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {ApiResources} from '../src/api-resources.js';
import {maximumGuestMilliseconds} from '../src/execution-credits.js';
import {prepareManagedGrantDatabase} from '../src/managed-api-grants.js';

const a='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',b='bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
const sessionA='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaad',sessionB='bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbe';
const renewedSession='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaf';
const token=claims=>Buffer.from('{"alg":"ES256"}').toString('base64url')+'.'+Buffer.from(JSON.stringify(claims)).toString('base64url')+'.fixture-signature';
const delay=ms=>new Promise(resolve=>setTimeout(resolve,ms));

// Actual server and HTTPS Identity-shaped disposable provider. Synthetic
// tokens/credits never contact Identity, Stripe or any customer database.
// The hosted VM harness supplies its independently operated real guest roles.
// The local pre-admission test never dispatches a guest.
export async function qualifyPythonCustomerHttp(config,{executeGuest=true}={}){
 const root=join(dirname(config.database),'customer-http');
 await mkdir(root,{mode:0o700});const key=join(root,'tls.key'),cert=join(root,'tls.crt');
 const grants=join(root,'grants.json'),database=join(root,'api.sqlite'),journal=join(root,'execution.sqlite'),bundleRoot=join(root,'bundles'),controllerFile=join(root,'controller.json');
 let provider,child,providerRequests=0;
 try{
  const tls=spawnSync('/usr/bin/openssl',['req','-x509','-newkey','rsa:2048','-nodes','-keyout',key,'-out',cert,'-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost'],{stdio:'ignore',timeout:10000});
  assert.equal(tls.status,0,'Disposable HTTPS certificate generation failed');
  const accepted=new Map();
  provider=createServer({key:await readFile(key),cert:await readFile(cert)},(req,res)=>{
   providerRequests++;
   const subject=accepted.get(req.headers.authorization);
   if(req.url!=='/auth/v1/user'||req.headers.apikey!=='public-fixture-key'||!subject){res.writeHead(401);res.end('{}');return;}
   res.writeHead(200,{'content-type':'application/json'});
   res.end(JSON.stringify({id:subject,email:'fixture@example.test',email_confirmed_at:'2026-01-01',factors:[]}));
  });
  await new Promise((resolve,reject)=>{provider.once('error',reject);provider.listen(0,'127.0.0.1',resolve);});
  const identityOrigin='https://localhost:'+provider.address().port,issuer=identityOrigin+'/auth/v1',now=Math.floor(Date.now()/1000);
  const claims={iss:issuer,aud:'authenticated',role:'authenticated',aal:'aal2',amr:[{method:'totp',timestamp:now}],exp:now+900};
  const tokenA=token({...claims,sub:a,session_id:sessionA}),tokenB=token({...claims,sub:b,session_id:sessionB});
  const renewed=token({...claims,sub:a,session_id:renewedSession}),weak=token({...claims,sub:a,session_id:sessionA,aal:'aal1',amr:[{method:'password',timestamp:now}]});
  for(const [value,subject] of [[tokenA,a],[tokenB,b],[renewed,a],[weak,a]])accepted.set('Bearer '+value,subject);
  const {scope}=config,foreignTenant='foreign-http-tenant';
  const permissions=['runs:read','runs:submit','usage:read'];
  await writeFile(grants,JSON.stringify({version:1,generation:1,grants:[
   {userId:a,tenantId:scope.tenantId,projects:[scope.projectId],permissions,requireMfa:true},
   {userId:b,tenantId:foreignTenant,projects:[scope.projectId],permissions,requireMfa:true}
  ]}),{mode:0o600,flag:'wx'});
  await writeFile(controllerFile,JSON.stringify({...config,database:journal,bundleRoot}),{mode:0o600,flag:'wx'});
  await prepareManagedGrantDatabase(database,config.workspaceRoot);
  const initialCredits=maximumGuestMilliseconds*2;
  const resources=new ApiResources(database);
  resources.configureExecutionCredits(true);
  try{
   for(const tenant of [scope.tenantId,foreignTenant]){
    assert.equal(resources.applyExecutionCreditEvent({id:'entitlement-'+tenant,tenant,kind:'ENTITLEMENT',generation:1,expires:Date.now()+900000,spendLimit:initialCredits,simultaneous:1}),true);
    assert.equal(resources.applyExecutionCreditEvent({id:'credit-'+tenant,tenant,kind:'CREDIT',units:initialCredits}),true);
   }
  }finally{resources.close();}
  child=spawn(process.execPath,[fileURLToPath(new URL('../src/server.js',import.meta.url))],{env:{
   PATH:process.env.PATH,PORT:'0',TESTLAB_HOST:'127.0.0.1',TESTLAB_AUTH_MODE:'identity',TESTLAB_IDENTITY_ORIGIN:identityOrigin,
   TESTLAB_IDENTITY_PUBLISHABLE_KEY:'public-fixture-key',TESTLAB_ACCESS_GRANTS_FILE:grants,TESTLAB_IDENTITY_SESSION_REVOCATION:'1',TESTLAB_EXECUTION_CREDITS:'1',
   TESTLAB_API_DB:database,TESTLAB_REPORT_ROOT:config.reportRoot,TESTLAB_WORKSPACE_ROOT:config.workspaceRoot,TESTLAB_TRUSTED_PROJECTS:'[]',
   TESTLAB_PYTHON_EXECUTION_CONFIG:controllerFile,NODE_EXTRA_CA_CERTS:cert
  },stdio:['ignore','pipe','pipe']});
  let stderr='',stdout='';
  child.stderr.on('data',chunk=>{stderr=(stderr+chunk).slice(-5000);});
  const origin=await new Promise((resolve,reject)=>{
   const timer=setTimeout(()=>reject(Error('Python API startup timeout: '+stderr)),15000);
   child.once('error',error=>{clearTimeout(timer);reject(error);});
   child.once('exit',()=>{clearTimeout(timer);reject(Error('Python API exited: '+stderr));});
   child.stdout.on('data',chunk=>{stdout=(stdout+chunk).slice(-5000);const match=/http:\/\/127\.0\.0\.1:\d+/.exec(stdout);if(match){clearTimeout(timer);resolve(match[0]);}});
  });
  const request=async(path,value=tokenA,body)=>{
   const response=await fetch(origin+path,{method:body===undefined?'GET':'POST',headers:{authorization:'Bearer '+value,'content-type':'application/json'},...(body===undefined?{}:{body:JSON.stringify(body)}),signal:AbortSignal.timeout(15000)});
   return {status:response.status,body:await response.json()};
  };
  const expect=async(path,status,value=tokenA,body)=>{
   const result=await request(path,value,body);assert.equal(result.status,status,JSON.stringify({path,status:result.status,body:result.body}));return result.body;
  };
  assert.equal((await expect('/health',200)).ok,true);
  const beforeForged=providerRequests;
  await expect('/capabilities/reviewed',401,'forged');
  assert.equal(providerRequests,beforeForged);
  await expect('/capabilities/reviewed',403,weak);
  const catalog=await expect('/capabilities/reviewed',200);
  assert.equal(catalog.scope,'REGISTERED_REVIEWED_PYTHON_PROJECT_PROFILES');assert.equal(catalog.productionReady,false);assert.equal(catalog.profiles.length,1);
  const offer=catalog.profiles[0];assert.equal(offer.project,scope.projectId);assert.equal(offer.environmentId,'qemu-python-project-v1');
  assert.deepEqual((await expect('/capabilities/reviewed',200,tokenB)).profiles,[]);
  const body={project:scope.projectId,requestId:'python-http-approved',profileId:offer.profileId,approvalSha256:offer.approvalSha256};
  assert.equal((await expect('/execution-jobs',409,tokenA,{project:body.project,requestId:body.requestId})).error,'EXECUTION_PROFILE_REQUIRED');
  assert.equal((await expect('/execution-jobs',409,tokenA,{...body,approvalSha256:'f'.repeat(64)})).error,'EXECUTION_APPROVAL_CHANGED');
  await expect('/execution-jobs',403,tokenB,body);
  await expect('/execution-jobs',400,tokenA,{...body,source:'not approved'});
  await expect('/runs',403,tokenA,{project:scope.projectId});
  const cleanUsage=await expect('/execution-usage',200);assert.equal(cleanUsage.spent,0);assert.equal(cleanUsage.held,0);
  let runId;
  if(executeGuest){
   const queued=await expect('/execution-jobs',202,tokenA,body);
   runId=queued.runId;assert.match(runId,/^[a-f0-9-]{36}$/);
   assert.equal((await expect('/execution-jobs',202,tokenA,body)).runId,runId);
   await expect('/execution-jobs/'+runId,404,tokenB);
   await expect('/execution-jobs/'+runId+'/cancel',404,tokenB,{});
   let completed;
   for(let elapsed=0;elapsed<180000;elapsed+=5000){
    completed=await expect('/execution-jobs/'+runId,200);
    if(['VERIFIED','BLOCKED'].includes(completed.state))break;
    await delay(5000);
   }
   assert.equal(completed.state,'VERIFIED',JSON.stringify(completed));
   assert.equal(completed.runtimeEvidence.kind,'reviewed-python-project');
   const report=completed.runtimeEvidence.report;
   assert.equal(report.behavior.testSummary.testsRun,2);assert.equal(report.meter.billingAuthorized,false);
   const metered=report.meter.workerGuestMilliseconds;assert.ok(Number.isSafeInteger(metered)&&metered>0);
   const usage=await expect('/execution-usage',200);assert.equal(usage.spent,metered);assert.equal(usage.held,0);assert.equal(usage.balance,initialCredits-metered);
   assert.equal((await expect('/execution-jobs',202,tokenA,body)).runId,runId);
   assert.equal((await expect('/execution-usage',200)).spent,metered);
   assert.equal((await expect('/execution-usage',200,tokenB)).spent,0);
   assert.deepEqual((await expect('/execution-jobs/recent',200,tokenB)).jobs,[]);
  }
  assert.equal((await expect('/identity/session/revoke',200,tokenA,{})).status,'REVOKED');
  assert.equal((await expect('/capabilities/reviewed',401)).error,'TESTLAB_SESSION_REVOKED');
  assert.equal((await expect('/capabilities/reviewed',200,renewed)).profiles.length,1);
  if(runId){assert.equal((await expect('/execution-jobs/'+runId,200,renewed)).state,'VERIFIED');await expect('/execution-jobs/'+runId,401);}
  return {status:executeGuest?'HTTP_GUEST_JOURNEY_VERIFIED':'HTTP_ADMISSION_VERIFIED'};
 }finally{
  if(child&&child.exitCode===null&&child.signalCode===null){
   const exited=once(child,'exit');child.kill('SIGTERM');const timer=setTimeout(()=>child.kill('SIGKILL'),10000);
   try{await exited;}finally{clearTimeout(timer);}
  }
  if(provider){provider.closeAllConnections();await new Promise(resolve=>provider.close(resolve));}
  await rm(root,{recursive:true,force:true});
 }
}
