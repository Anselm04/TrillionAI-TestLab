import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createServer} from 'node:https';
import {spawn,spawnSync} from 'node:child_process';
import {mkdtemp,readFile,rm,mkdir,writeFile} from 'node:fs/promises';
import {createHash} from 'node:crypto';
import {join,resolve} from 'node:path';
import {tmpdir} from 'node:os';
import {once} from 'node:events';
import {sealReport} from '../src/evidence.js';
import {persistReport} from '../src/core.js';
import {ApiResources} from '../src/api-resources.js';
import {sourceManifestDigest} from '../src/immutable-node-runner.js';
const a='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',b='bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
const reportA='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaab',reportB='bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbc';
const token=c=>Buffer.from('{"alg":"ES256"}').toString('base64url')+'.'+Buffer.from(JSON.stringify(c)).toString('base64url')+'.fixture-signature';
test('actual API enforces provider authentication, MFA, tenant ownership and blocked execution boundaries', {timeout:process.env.TESTLAB_IDENTITY_VM_E2E==='1'?240000:30000}, async t=>{
 const root=await mkdtemp(join(tmpdir(),'identity-api-'));t.after(()=>rm(root,{recursive:true,force:true}));
 const docker=process.env.TESTLAB_IDENTITY_DOCKER_E2E==='1';
 const vm=process.env.TESTLAB_IDENTITY_VM_E2E==='1',isolated=docker||vm;
 const workspace=join(root,'workspace'),snapshots=join(root,'snapshots');
 const source="const test=require('node:test'); const assert=require('node:assert/strict'); test('observed fixture',()=>assert.equal(2+2,4));";
 const revision=sourceManifestDigest([{path:'fixture.test.js',bytes:Buffer.byteLength(source),sha256:createHash('sha256').update(source).digest('hex')}]);
 let profiles=[];
 if(isolated){
  if(vm)profiles=[{project:'approved',revisionSha256:revision,engine:'qemu-node'}];
  else{
   const image=spawnSync('docker',['image','inspect','node:22-alpine','--format','{{index .RepoDigests 0}}'],{encoding:'utf8',timeout:10000});
   assert.equal(image.status,0,'Pinned Docker image must be prepared by the real Docker E2E job');
   profiles=[{project:'approved',revisionSha256:revision,image:image.stdout.trim()}];
  }
  await mkdir(join(workspace,'approved'),{recursive:true});await writeFile(join(workspace,'approved','fixture.test.js'),source);
 }
 const cert=join(root,'authority.pem'),key=join(root,'authority.key');
 const generated=spawnSync('/usr/bin/openssl',['req','-x509','-newkey','rsa:2048','-nodes','-keyout',key,'-out',cert,'-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost'],{stdio:'ignore',timeout:10000});
 assert.equal(generated.status,0,'HTTPS fixture certificate generation failed');
 const accepted=new Map();let providerRequests=0;
 const provider=createServer({key:await readFile(key),cert:await readFile(cert)},(req,res)=>{
  providerRequests++;
  const user=accepted.get(req.headers.authorization);
  if(req.url!=='/auth/v1/user'||req.headers.apikey!=='public-fixture-key'||!user){res.writeHead(401);res.end('{}');return;}
  res.writeHead(200,{'content-type':'application/json'});res.end(JSON.stringify({id:user,email:'fixture@example.com',email_confirmed_at:'2026-01-01',user_metadata:{tenantId:'tenant-b',permissions:['farm:read']}}));
 });
 await new Promise((yes,no)=>{provider.once('error',no);provider.listen(0,'127.0.0.1',yes);});
 t.after(()=>new Promise(r=>provider.close(r)));
 const issuer='https://localhost:'+provider.address().port+'/auth/v1';
 const claims={iss:issuer,aud:'authenticated',role:'authenticated',aal:'aal2',exp:Math.floor(Date.now()/1000)+300};
 const tokenA=token({...claims,sub:a}),tokenB=token({...claims,sub:b}),weak=token({...claims,sub:a,aal:'aal1'});
 for(const [value,user] of [[tokenA,a],[tokenB,b],[weak,a]])accepted.set('Bearer '+value,user);
 const reports=join(root,'reports'),db=join(root,'access.sqlite');
 for(const id of [reportA,reportB])await persistReport(reports,sealReport({schemaVersion:1,id,project:'approved',status:'PASSED',productionReady:false,observations:[{status:'PASSED',exitCode:0,timedOut:false,evidence:{executorError:null}}]}));
 const resources=new ApiResources(db);
 resources.bind('run',reportA,'tenant-a');resources.bind('run',reportB,'tenant-b');resources.close();
 const grants=[a,b].map((userId,i)=>({userId,tenantId:'tenant-'+(i?'b':'a'),projects:['approved'],permissions:['runs:read','runs:submit','mobile:submit'],requireMfa:true}));
 const child=spawn(process.execPath,[resolve('src/server.js')],{env:{...process.env,PORT:'0',TESTLAB_HOST:'127.0.0.1',TESTLAB_AUTH_MODE:'identity',TESTLAB_IDENTITY_ORIGIN:issuer.slice(0,-8),TESTLAB_IDENTITY_PUBLISHABLE_KEY:'public-fixture-key',TESTLAB_ACCESS_GRANTS:JSON.stringify(grants),TESTLAB_API_DB:db,TESTLAB_REPORT_ROOT:reports,TESTLAB_TRUSTED_PROJECTS:JSON.stringify(profiles),TESTLAB_WORKSPACE_ROOT:workspace,TESTLAB_SNAPSHOT_ROOT:snapshots,TESTLAB_RACK_DB:'',TESTLAB_DEVICE_ALLOWLIST:'',TESTLAB_MOBILE_JOB_DB:'',TESTLAB_TESTKUBE_ORIGIN:'',NODE_EXTRA_CA_CERTS:cert},stdio:['ignore','pipe','pipe']});
 t.after(async()=>{if(child.exitCode!==null)return;child.kill('SIGTERM');const timer=setTimeout(()=>child.kill('SIGKILL'),2000);try{await once(child,'exit');}finally{clearTimeout(timer);}});
 const origin=await new Promise((yes,no)=>{
  let output='';const timer=setTimeout(()=>no(Error('API startup timeout')),5000);
  child.once('exit',()=>{clearTimeout(timer);no(Error('API failed to start'));});
  child.stdout.on('data',chunk=>{output+=chunk;const match=/http:\/\/127\.0\.0\.1:(\d+)/.exec(output);if(match){clearTimeout(timer);yes(match[0]);}});
 });
 const request=(path,value=tokenA,body)=>fetch(origin+path,{method:body===undefined?'GET':'POST',headers:{authorization:'Bearer '+value,'content-type':'application/json'},...(body===undefined?{}:{body:JSON.stringify(body)}),signal:AbortSignal.timeout(vm?120000:docker?15000:5000)});
 assert.equal((await request('/runs/'+reportA)).status,200);
 assert.equal((await request('/runs/'+reportA,tokenB)).status,404);
 assert.equal((await request('/runs/'+reportB,tokenB)).status,200);
 assert.equal((await request('/runs/compare/'+reportA+'/'+reportB)).status,404);
 assert.equal((await request('/device-farm')).status,403);
 assert.equal((await request('/capabilities',weak)).status,403);
 const before=providerRequests;
 assert.equal((await request('/capabilities',token({...claims,sub:a,aud:'other'}))).status,401);
 assert.equal(providerRequests,before,'Wrong audience must not reach the provider');
 assert.equal((await request('/runs',tokenA,{project:'unapproved'})).status,403);
 if(isolated){
  const executed=await request('/runs',tokenA,{project:'approved'});
  const report=await executed.json();assert.equal(executed.status,200,JSON.stringify(report));
  assert.equal(report.status,'PASSED');assert.equal(report.sourceRevision.sha,revision);assert.equal(report.execution.cleanupVerified,true);
  assert.equal((await request('/runs/'+report.id)).status,200);
  assert.equal((await request('/runs/'+report.id,tokenB)).status,404);
  await writeFile(join(workspace,'approved','fixture.test.js'),'changed source');
  assert.equal((await request('/runs',tokenA,{project:'approved'})).status,400);
  await writeFile(join(workspace,'approved','fixture.test.js'),source);
  const other=await request('/runs',tokenB,{project:'approved'});
  assert.equal(other.status,200);const otherReport=await other.json();
  assert.equal(otherReport.status,'PASSED');assert.equal((await request('/runs/'+otherReport.id)).status,404);
 }else{
  const mutable=await request('/runs',tokenA,{project:'approved'});
  assert.equal(mutable.status,403);assert.equal((await mutable.json()).error,'IMMUTABLE_EXECUTION_REQUIRED');
 }
 assert.equal((await request('/mobile-jobs',tokenA,{profileId:'unapproved'})).status,403);
 assert.equal((await request('/capabilities','forged')).status,401);
});
