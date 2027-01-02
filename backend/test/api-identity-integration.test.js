import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createServer} from 'node:https';
import {spawn,spawnSync} from 'node:child_process';
import {mkdtemp,readFile,rm,mkdir,writeFile,chmod,chown,rename} from 'node:fs/promises';
import {createHash,generateKeyPairSync,randomBytes} from 'node:crypto';
import {join,resolve} from 'node:path';
import {tmpdir} from 'node:os';
import {once} from 'node:events';
import {sealReport} from '../src/evidence.js';
import {persistReport} from '../src/core.js';
import {ApiResources} from '../src/api-resources.js';
import {SubmissionAdmission} from '../src/submission-admission.js';
import {admitAndStageSubmission} from '../src/submission-intake.js';
import {provisionSubmissionProject} from '../src/submission-worker-provision.js';
import {assembleSubmissionProfiles} from '../src/submission-profile-assembly.js';
import {sourceManifestDigest} from '../src/immutable-node-runner.js';
import {createFormalEvidenceReviewer,createFormalEvidenceWorker} from '../src/formal-evidence.js';
import {formalDigest,normalizeFormalModel} from '../src/formal-model.js';
const a='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',b='bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
const reportA='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaab',reportB='bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbc';
const sessionA='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaad',sessionB='bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbe';
const token=c=>Buffer.from('{"alg":"ES256"}').toString('base64url')+'.'+Buffer.from(JSON.stringify(c)).toString('base64url')+'.fixture-signature';
const formalId='dddddddd-dddd-4ddd-8ddd-dddddddddddd';
async function formalFixture(root){
 const scope={runId:formalId,tenantId:'tenant-a',solverSha256:'d'.repeat(64)};
 const model={version:1,id:'approval-model',revisionSha256:'a'.repeat(64),requirements:['TEST-APPROVAL'],
  variables:['approved'],initial:'approved',invariant:'approved',steps:1,
  actions:[{id:'retain',when:true,set:{approved:'approved'}}]};
 const workerKeys=generateKeyPairSync('ed25519'),reviewerKeys=generateKeyPairSync('ed25519');
 const workerPublicKey=join(root,'formal-worker.pub'),reviewerPublicKey=join(root,'formal-reviewer.pub');
 const evidenceFile=join(root,'formal-evidence.json'),catalog=join(root,'formal-catalog.json');
 await Promise.all([
  writeFile(workerPublicKey,workerKeys.publicKey.export({type:'spki',format:'pem'}),{mode:0o600}),
  writeFile(reviewerPublicKey,reviewerKeys.publicKey.export({type:'spki',format:'pem'}),{mode:0o600}),
  writeFile(catalog,JSON.stringify({version:1,entries:[{scope,model,project:'approved',evidenceFile,workerPublicKey,reviewerPublicKey}]}),{mode:0o600})
 ]);
 const verifier={evaluate:async()=>({modelId:model.id,modelSha256:formalDigest(normalizeFormalModel(model)),
  revisionSha256:model.revisionSha256,tool:{librarySha256:scope.solverSha256},assumptions:['Registered model fixture.'],
  status:'BOUNDED_VERIFICATION_PASSED'}),verify:async()=>true};
 const worker=createFormalEvidenceWorker({database:join(root,'formal-worker.sqlite'),verifier,privateKey:workerKeys.privateKey});
 const reviewer=createFormalEvidenceReviewer({database:join(root,'formal-reviewer.sqlite'),verifier,
  workerPublicKey:workerKeys.publicKey,privateKey:reviewerKeys.privateKey});
 try {
  const observation=await worker.produce({model,scope});
  await writeFile(evidenceFile,JSON.stringify(await reviewer.review({model,scope,observation})),{mode:0o600});
 } finally {
  reviewer.close();worker.close();
 }
 return catalog;
}
test('actual API enforces provider authentication, MFA, tenant ownership and blocked execution boundaries', {timeout:process.env.TESTLAB_IDENTITY_VM_E2E==='1'?360000:30000}, async t=>{
 const root=await mkdtemp(join(tmpdir(),'identity-api-'));t.after(()=>rm(root,{recursive:true,force:true}));
 const docker=process.env.TESTLAB_IDENTITY_DOCKER_E2E==='1';
 const vm=process.env.TESTLAB_IDENTITY_VM_E2E==='1',isolated=docker||vm;
 const separated=process.env.TESTLAB_SEPARATED_VM_E2E==='1';
 const identities={controllerUid:21001,workerUid:21002,reviewerUid:21003};
 if(separated){assert.ok(vm);assert.equal(process.getuid(),0);await chmod(root,0o755);}
 const account=role=>separated?{uid:identities[role+'Uid'],gid:identities[role+'Uid']}:{};
 const own=async(path,role)=>{if(separated)await chown(path,identities[role+'Uid'],identities[role+'Uid']);};
 const privateDir=async(name,role)=>{const path=join(root,name);await mkdir(path,{mode:0o700});await own(path,role);return path;};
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
 const accepted=new Map(),lifecycle=new Map();let providerRequests=0;
 const provider=createServer({key:await readFile(key),cert:await readFile(cert)},(req,res)=>{
  providerRequests++;
  const user=accepted.get(req.headers.authorization);
  if(req.url!=='/auth/v1/user'||req.headers.apikey!=='public-fixture-key'||!user){res.writeHead(401);res.end('{}');return;}
  const factors=user===b?[{id:'verified-totp',factor_type:'totp',status:'verified'}]:[];
  res.writeHead(200,{'content-type':'application/json'});res.end(JSON.stringify({id:user,email:'fixture@example.com',email_confirmed_at:'2026-01-01',factors,user_metadata:{tenantId:'tenant-b',permissions:['farm:read']},...lifecycle.get(user)}));
 });
 await new Promise((yes,no)=>{provider.once('error',no);provider.listen(0,'127.0.0.1',yes);});
 t.after(()=>new Promise(r=>provider.close(r)));
 const issuer='https://localhost:'+provider.address().port+'/auth/v1';
 const timestamp=Math.floor(Date.now()/1000);
 const claims={iss:issuer,aud:'authenticated',role:'authenticated',aal:'aal2',amr:[{method:'totp',timestamp}],exp:timestamp+300};
 const tokenA=token({...claims,sub:a,session_id:sessionA}),tokenB=token({...claims,sub:b,session_id:sessionB});
 const renewedA=token({...claims,sub:a,session_id:sessionA,exp:claims.exp+60});
 const stillActive=token({...claims,sub:a,session_id:'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaf'});
 const passwordClaims={...claims,aal:'aal1',amr:[{method:'password',timestamp}]};
 const weak=token({...passwordClaims,sub:a,session_id:sessionA});
 const weakEnrolled=token({...passwordClaims,sub:b,session_id:sessionB});
 for(const [value,user] of [[tokenA,a],[renewedA,a],[stillActive,a],[tokenB,b],[weak,a],[weakEnrolled,b]])accepted.set('Bearer '+value,user);
 const apiRoot=separated?await privateDir('api-state','controller'):root;
 const reports=join(apiRoot,'reports'),db=join(apiRoot,'access.sqlite');
 for(const id of [reportA,reportB])await persistReport(reports,sealReport({schemaVersion:1,id,project:'approved',status:'PASSED',productionReady:false,observations:[{status:'PASSED',exitCode:0,timedOut:false,evidence:{executorError:null}}]}));
 if(vm)await chmod(reports,0o700);
 const resources=new ApiResources(db);
 resources.bind('run',reportA,'tenant-a');resources.bind('run',reportB,'tenant-b');resources.close();
 let submissionProject,assembled;
 let workerWorkspace=workspace,reviewerWorkspace=workspace;
 if(separated){
  const intakeRoot=join(root,'intake'),scratchRoot=join(root,'provision-scratch');
  workerWorkspace=join(root,'worker-source');reviewerWorkspace=join(root,'reviewer-source');
  for(const dir of [intakeRoot,scratchRoot,workerWorkspace,reviewerWorkspace])await mkdir(dir,{mode:0o700});
  const admission=new SubmissionAdmission(join(root,'submissions.sqlite'));
  try{
   const payload=Buffer.from(source);
   const row=await admitAndStageSubmission({admission,root:intakeRoot,tenantId:'tenant-a',entries:[{path:'fixture.test.js',type:'file',bytes:payload.length,sha256:createHash('sha256').update(payload).digest('hex')}],readChunks:async function*(){yield payload;}});
   submissionProject=row.stagedId;
   const guest={kernel:process.env.TESTLAB_VM_KERNEL,initrd:process.env.TESTLAB_VM_INITRD,kernelSha256:process.env.TESTLAB_VM_KERNEL_SHA256,initrdSha256:process.env.TESTLAB_VM_INITRD_SHA256};
   const opts={admission,tenantId:'tenant-a',submissionId:row.id,intakeRoot,scratchRoot,guestPolicy:guest,checkCapacity:async()=>true};
   const workerApproval=await provisionSubmissionProject({...opts,workspaceRoot:workerWorkspace});
   const reviewerApproval=await provisionSubmissionProject({...opts,workspaceRoot:reviewerWorkspace});
   assembled=assembleSubmissionProfiles({workerApproval,reviewerApproval,workerGuest:guest,reviewerGuest:guest});
  }finally{admission.close();}
  for(const [dir,role] of [[workerWorkspace,'worker'],[reviewerWorkspace,'reviewer']]){
   await mkdir(join(dir,'approved'),{mode:0o700});await writeFile(join(dir,'approved','fixture.test.js'),source);
   const uid=identities[role+'Uid'];assert.equal(spawnSync('chown',['-R',uid+':'+uid,dir]).status,0);
  }
 }
 const grants=[a,b].map((userId,i)=>({userId,tenantId:'tenant-'+(i?'b':'a'),projects:separated?['approved',submissionProject]:['approved'],permissions:['runs:read','runs:submit','mobile:submit',...(separated?['usage:read']:[]),...(!isolated?['account:erasure']:[])],requireMfa:i===0}));
 const grantFile=join(apiRoot,'grants.json');
 async function publishGrants(generation,grants) {
  const pending=grantFile+'.next';
  await writeFile(pending,JSON.stringify({version:1,generation,grants}),{mode:0o600,flag:'wx'});
  await rename(pending,grantFile);
 }
 const managed=!isolated||separated;
 const initialCredits=1_000_000;
 if(managed){
  await mkdir(workspace,{recursive:true});
  await chmod(db,0o600);
  await publishGrants(1,grants);
 }
 if(separated){
  const ledger=new ApiResources(db);
  try {
   ledger.configureExecutionCredits(true);
   for(const {tenantId:tenant} of grants){
    ledger.applyExecutionCreditEvent({kind:'ENTITLEMENT',id:tenant+'-test-plan',tenant,generation:1,
     expires:Date.now()+600000,spendLimit:initialCredits,simultaneous:2});
    ledger.applyExecutionCreditEvent({kind:'CREDIT',id:tenant+'-test-payment',tenant,units:initialCredits});
   }
  }finally{ledger.close();}
 }
 let nodeConfig='',reviewerChild,reviewerPort,reviewToken,workerChild,workerPort,workerToken;
 const reviewRoot=separated?await privateDir('review-state','reviewer'):root;
 const workerRoot=separated?await privateDir('worker-state','worker'):root;
 if(separated){const result=spawnSync('chown',['-R',String(identities.controllerUid)+':'+identities.controllerUid,apiRoot]);assert.equal(result.status,0);}
 if(vm){
  const worker=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519');reviewToken=randomBytes(32).toString('hex');
  for(const [name,key,kind] of [['worker.key',worker.privateKey,'pkcs8'],['worker.pub',worker.publicKey,'spki'],['reviewer.key',reviewer.privateKey,'pkcs8'],['reviewer.pub',reviewer.publicKey,'spki']])await writeFile(join(root,name),key.export({type:kind,format:'pem'}),{mode:kind==='spki'&&separated?0o644:0o600});
  if(separated){await own(join(root,'worker.key'),'worker');await own(join(root,'reviewer.key'),'reviewer');await chmod(cert,0o644);}
  const vmProfiles=[{id:'approved-suite',project:'approved',revisionSha256:revision,kernel:process.env.TESTLAB_VM_KERNEL,initrd:process.env.TESTLAB_VM_INITRD,kernelSha256:process.env.TESTLAB_VM_KERNEL_SHA256,initrdSha256:process.env.TESTLAB_VM_INITRD_SHA256}];
  const workerProfiles=separated?[...vmProfiles,assembled.workerProfile]:vmProfiles;
  const reviewerProfiles=separated?[...vmProfiles,assembled.reviewerProfile]:vmProfiles;
  const controllerProfiles=separated?[...vmProfiles,assembled.controllerProfile]:vmProfiles;
  const reviewConfig=join(reviewRoot,'reviewer.json');
  await writeFile(reviewConfig,JSON.stringify({profiles:reviewerProfiles,workspaceRoot:reviewerWorkspace,snapshotRoot:join(reviewRoot,'review-snapshots'),reportRoot:join(reviewRoot,'review-reports'),database:join(reviewRoot,'review.sqlite'),...(separated?identities:{}),workerPublicKey:join(root,'worker.pub'),reviewerPrivateKey:join(root,'reviewer.key'),controllerToken:reviewToken}),{mode:0o600});
  await own(reviewConfig,'reviewer');
  reviewerChild=spawn(process.execPath,[resolve('src/node-reviewer-main.js')],{...account('reviewer'),env:{...process.env,TESTLAB_NODE_REVIEW_CONFIG:reviewConfig},stdio:['ignore','pipe','pipe']});
  t.after(async()=>{if(reviewerChild.exitCode!==null)return;reviewerChild.kill('SIGTERM');await once(reviewerChild,'exit');});
  reviewerPort=await new Promise((yes,no)=>{
   let logs='';const timer=setTimeout(()=>no(Error('Reviewer startup timeout '+logs)),10000);
   reviewerChild.stderr.on('data',chunk=>{logs+=chunk;});reviewerChild.once('exit',()=>{clearTimeout(timer);no(Error('Reviewer startup failed '+logs));});
   reviewerChild.stdout.on('data',chunk=>{const match=/"port":(\d+)/.exec(String(chunk));if(match){clearTimeout(timer);yes(Number(match[1]));}});
  });
  if(separated){
   workerToken=randomBytes(32).toString('hex');
   const workerConfig=join(workerRoot,'worker.json');
   await writeFile(workerConfig,JSON.stringify({...identities,profiles:workerProfiles,workspaceRoot:workerWorkspace,snapshotRoot:join(workerRoot,'snapshots'),reportRoot:join(workerRoot,'reports'),database:join(workerRoot,'worker.sqlite'),workerPrivateKey:join(root,'worker.key'),controllerToken:workerToken}),{mode:0o600});
   await own(workerConfig,'worker');
   workerChild=spawn(process.execPath,[resolve('src/node-worker-main.js')],{...account('worker'),env:{...process.env,TESTLAB_NODE_WORKER_CONFIG:workerConfig},stdio:['ignore','pipe','pipe']});
   t.after(async()=>{if(workerChild.exitCode!==null)return;workerChild.kill('SIGTERM');await once(workerChild,'exit');});
   workerPort=await new Promise((yes,no)=>{let logs='';const timer=setTimeout(()=>no(Error('Worker startup timeout '+logs)),10000);workerChild.stderr.on('data',c=>{logs+=c;});workerChild.once('exit',()=>{clearTimeout(timer);no(Error('Worker startup failed '+logs));});workerChild.stdout.on('data',c=>{const match=/"port":(\d+)/.exec(String(c));if(match){clearTimeout(timer);yes(Number(match[1]));}});});
   for(const role of ['controller','worker','reviewer'])for(const owner of ['worker','reviewer']){
    const check=spawnSync(process.execPath,['-e','require("node:fs").readFileSync(process.argv[1])',join(root,owner+'.key')],{...account(role)});
    assert.equal(check.status,role===owner?0:1,'Signing key access must match service owner');
   }
  }
  nodeConfig=join(apiRoot,'node-api.json');
  await writeFile(nodeConfig,JSON.stringify({profiles:controllerProfiles,snapshotRoot:join(apiRoot,'job-snapshots'),bundleRoot:join(apiRoot,'bundles'),database:join(apiRoot,'execution.sqlite'),...(separated?{...identities,workerPort,workerToken,workerPublicKey:join(root,'worker.pub')}:{workerPrivateKey:join(root,'worker.key')}),reviewerPublicKey:join(root,'reviewer.pub'),reviewerPort,controllerToken:reviewToken}),{mode:0o600});
  await own(nodeConfig,'controller');
 }
 const formalCatalog=isolated?undefined:await formalFixture(apiRoot);
 const child=spawn(process.execPath,[resolve('src/server.js')],{...account('controller'),env:{...process.env,PORT:'0',TESTLAB_HOST:'127.0.0.1',TESTLAB_AUTH_MODE:'identity',TESTLAB_IDENTITY_ORIGIN:issuer.slice(0,-8),TESTLAB_IDENTITY_PUBLISHABLE_KEY:'public-fixture-key',TESTLAB_ACCESS_GRANTS:managed?undefined:JSON.stringify(grants),TESTLAB_ACCESS_GRANTS_FILE:managed?grantFile:undefined,TESTLAB_IDENTITY_SESSION_REVOCATION:managed?'1':undefined,TESTLAB_EXECUTION_CREDITS:separated?'1':undefined,TESTLAB_ACCOUNT_DELETION_REQUESTS:isolated?undefined:'1',TESTLAB_FORMAL_RESULTS_CONFIG:formalCatalog,TESTLAB_API_DB:db,TESTLAB_REPORT_ROOT:reports,TESTLAB_TRUSTED_PROJECTS:JSON.stringify(separated?[]:profiles),TESTLAB_WORKSPACE_ROOT:workspace,TESTLAB_SNAPSHOT_ROOT:separated?'':snapshots,TESTLAB_NODE_EXECUTION_CONFIG:nodeConfig,TESTLAB_RACK_DB:'',TESTLAB_DEVICE_ALLOWLIST:'',TESTLAB_MOBILE_JOB_DB:'',TESTLAB_TESTKUBE_ORIGIN:'',NODE_EXTRA_CA_CERTS:cert},stdio:['ignore','pipe','pipe']});
 t.after(async()=>{if(child.exitCode!==null)return;child.kill('SIGTERM');const timer=setTimeout(()=>child.kill('SIGKILL'),2000);try{await once(child,'exit');}finally{clearTimeout(timer);}});
 const origin=await new Promise((yes,no)=>{
  let output='';const timer=setTimeout(()=>no(Error('API startup timeout')),5000);
  child.once('exit',()=>{clearTimeout(timer);no(Error('API failed to start'));});
  child.stdout.on('data',chunk=>{output+=chunk;const match=/http:\/\/127\.0\.0\.1:(\d+)/.exec(output);if(match){clearTimeout(timer);yes(match[0]);}});
 });
 const request=(path,value=tokenA,body)=>fetch(origin+path,{method:body===undefined?'GET':'POST',headers:{authorization:'Bearer '+value,'content-type':'application/json'},...(body===undefined?{}:{body:JSON.stringify(body)}),signal:AbortSignal.timeout(vm?120000:docker?15000:5000)});
 const submit=(project,value=tokenA,{requestId=randomBytes(16).toString('hex'),...extra}={})=>request(
  '/execution-jobs',value,{project,...(separated?{requestId}:{}),...extra});
 assert.equal((await request('/runs/'+reportA)).status,200);
 assert.equal((await request('/runs/'+reportA,tokenB)).status,404);
 assert.equal((await request('/runs/'+reportB,tokenB)).status,200);
 lifecycle.set(a,{banned_until:new Date(Date.now()+60000).toISOString()});
 assert.equal((await request('/runs/'+reportA)).status,401);
 assert.equal((await request('/runs/'+reportB,tokenB)).status,200);
 lifecycle.set(a,{deleted_at:new Date().toISOString()});
 assert.equal((await request('/runs/'+reportA)).status,401);
 lifecycle.delete(a);
 assert.equal((await request('/runs/'+reportA)).status,200);
 assert.equal((await request('/runs/compare/'+reportA+'/'+reportB)).status,404);
 assert.equal((await request('/device-farm')).status,403);
 assert.equal((await request('/capabilities',weak)).status,403);
 assert.equal((await request('/capabilities',weakEnrolled)).status,403);
 const directCapabilityResponse=await request('/capabilities',tokenA);assert.equal(directCapabilityResponse.status,200);
 assert.equal((await directCapabilityResponse.json()).supportsDirectNodeRuns,docker&&!vm&&!separated);
 assert.equal((await request('/capabilities/reviewed',weak)).status,403);
 assert.equal((await request('/capabilities/reviewed','forged')).status,401);
 const requirementResponse=await request('/languages/go/requirements',tokenA);
 assert.equal(requirementResponse.status,200);const requirementTrace=await requirementResponse.json();
 assert.equal(requirementTrace.languages[0].id,'go');assert.equal(requirementTrace.summary.total,50);assert.equal(requirementTrace.productionReady,false);
 assert.equal(requirementTrace.languages[0].customerRunStatus,'NOT_EXECUTED');
 assert.equal((await request('/languages/not-a-language/requirements',tokenA)).status,404);
 assert.equal((await request('/languages/go/requirements','forged')).status,401);
 assert.equal((await request('/languages/go/requirements',weak)).status,403);
 const strategyInput={languageId:'csharp',goal:'SEMANTIC',revisionSha256:revision};
 const strategyResponse=await request('/languages/verification-strategy',tokenA,strategyInput);
 assert.equal(strategyResponse.status,200);
 const strategy=await strategyResponse.json();
 assert.equal(strategy.revisionSha256,revision);
 assert.ok(['REVIEW_REQUIRED','GAPS_REMAIN'].includes(strategy.status));
 assert.ok(strategy.stages.find(stage=>stage.requirementId==='LANG-06').profiles.some(profile=>profile.profileId==='submitted-csharp-roslyn-closed-semantic'));
 for(const flag of ['executed','customerExecutionAuthorized','cacheReuseAuthorized','productionReady','deploymentAuthorized'])assert.equal(strategy[flag],false);
 assert.equal((await request('/languages/verification-strategy','forged',strategyInput)).status,401);
 assert.equal((await request('/languages/verification-strategy',weak,strategyInput)).status,403);
 assert.equal((await request('/languages/verification-strategy',tokenA,{...strategyInput,command:'run arbitrary command'})).status,400);
 assert.equal((await request('/languages/verification-strategy',tokenA,{...strategyInput,languageId:'unknown'})).status,400);

 assert.equal((await request('/execution-jobs/recent','forged')).status,401);
 assert.equal((await request('/execution-jobs/recent',weak)).status,403);
 assert.equal((await request('/execution-jobs/recent')).status,vm?200:503);
 const reviewedCatalog=await request('/capabilities/reviewed');
 assert.equal(reviewedCatalog.status,vm?200:503);
 if(vm){
  const catalog=await reviewedCatalog.json();
  assert.equal(catalog.scope,'REGISTERED_REVIEWED_NODE_PROFILES');
  assert.equal(catalog.productionReady,false);
  assert.deepEqual(catalog.profiles.map(p=>p.project).sort(),(separated?['approved',submissionProject]:['approved']).sort());
  assert.ok(catalog.profiles.every(p=>p.runStatus==='NOT_EXECUTED'&&/^[a-f0-9]{64}$/.test(p.definitionSha256)));
  const foreign=await request('/capabilities/reviewed',tokenB);
  assert.equal(foreign.status,200);
  assert.deepEqual((await foreign.json()).profiles.map(p=>p.project),['approved']);
 }
 const before=providerRequests;
 assert.equal((await request('/capabilities',token({...claims,sub:a,aud:'other'}))).status,401);
 assert.equal(providerRequests,before,'Wrong audience must not reach the provider');
 assert.equal((await request('/runs',tokenA,{project:'unapproved'})).status,403);
 if(isolated){
  if(separated){const blocked=await request('/runs',tokenA,{project:'approved'});assert.equal(blocked.status,403);assert.equal((await blocked.json()).error,'ISOLATED_EXECUTION_JOB_REQUIRED');}
  else{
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
  }
  if(vm){
   assert.equal((await submit('approved',tokenA,{command:'echo fake'})).status,400);
   const requestId='qualified-reviewed-run';
   const {profiles}=await (await request('/capabilities/reviewed')).json();
   const {approvalSha256,profileId}=profiles.find(p=>p.project==='approved');
   assert.equal((await submit('approved',tokenA,{requestId,approvalSha256:'bad'})).status,409);
   const submitted=await submit('approved',tokenA,{requestId,approvalSha256,profileId});assert.equal(submitted.status,202);const queued=await submitted.json();
   if(separated){
    const replay=await submit('approved',tokenA,{requestId});
    assert.equal(replay.status,202);
    assert.equal((await replay.json()).runId,queued.runId);
   }
   assert.equal((await request('/execution-jobs/'+queued.runId,tokenB)).status,404);
   const recent=await (await request('/execution-jobs/recent')).json();
   assert.deepEqual(recent.jobs,[{runId:queued.runId,project:'approved',profileId:queued.profileId,
    revisionSha256:queued.revisionSha256,definitionSha256:queued.definitionSha256}]);
   assert.deepEqual((await (await request('/execution-jobs/recent',tokenB)).json()).jobs,[]);
   assert.equal((await request('/execution-jobs/'+queued.runId+'/cancel',tokenB,{})).status,404);
   // Both VM jobs share the same API tenant as the authorization and
   // accounting assertions. Use the dashboard cadence, leaving space
   // within 60 requests/min even if both jobs finish in one window.
   const pollMs=5000,observationMs=180000;
   let completed;
   for(let elapsed=0;elapsed<observationMs;elapsed+=pollMs){
    const polled=await request('/execution-jobs/'+queued.runId);assert.equal(polled.status,200);completed=await polled.json();
    if(['VERIFIED','BLOCKED'].includes(completed.state))break;
    await new Promise(r=>setTimeout(r,pollMs));
   }
   assert.equal(completed.state,'VERIFIED',JSON.stringify(completed));assert.equal(completed.result.observation.status,'PASSED');
   assert.equal(completed.review.body.decision,'EVIDENCE_ACCEPTED');assert.notEqual(completed.independent.id,completed.report.id);assert.notEqual(completed.review.body.reviewerKeyId,completed.attestation.body.workerKeyId);
   if(separated){
    const meter=completed.report.execution.guestMilliseconds;
    assert.ok(Number.isSafeInteger(meter)&&meter>0);
    const usage=await request('/execution-usage');
    assert.equal(usage.status,200);
    const ledger=await usage.json();
    assert.equal(ledger.spent,meter);
    assert.equal(ledger.balance,initialCredits-meter);
    assert.equal(ledger.held,0);
    const otherUsage=await request('/execution-usage',tokenB);
    assert.equal(otherUsage.status,200);
    assert.equal((await otherUsage.json()).spent,0);
    const cursorPath='/execution-usage/before/'+queued.runId;
    assert.equal((await request(cursorPath,tokenB)).status,404);
    const ownPage=await request(cursorPath);
    assert.equal(ownPage.status,200);
    assert.deepEqual((await ownPage.json()).latestExecutions,[]);
   }
   assert.equal((await request('/runs/'+completed.report.id)).status,404,'Reviewed jobs cannot bypass signed job reader through raw reports');
   const expected=Object.fromEntries(['runId','profileId','definitionSha256','revisionSha256'].map(k=>[k,completed[k]]));
   const repeated=await fetch('http://127.0.0.1:'+reviewerPort+'/node-review',{method:'POST',headers:{authorization:'Bearer '+reviewToken,'content-type':'application/json'},body:JSON.stringify({expected,report:completed.report,attestation:completed.attestation})});
   assert.equal(repeated.status,200);assert.equal((await repeated.json()).independent.id,completed.independent.id,'Completed independent review must not rerun on replay');
   if(separated){
    assert.equal((await submit(submissionProject,tokenB)).status,403);
    const submission=await submit(submissionProject);
    assert.equal(submission.status,202);const submittedJob=await submission.json();
    assert.equal((await request('/execution-jobs/'+submittedJob.runId,tokenB)).status,404);
    assert.equal((await request('/execution-jobs/'+submittedJob.runId+'/cancel',tokenB,{})).status,404);
    let verified;
    for(let elapsed=0;elapsed<observationMs;elapsed+=pollMs){
     const response=await request('/execution-jobs/'+submittedJob.runId);
     assert.equal(response.status,200);verified=await response.json();
     if(['VERIFIED','BLOCKED'].includes(verified.state))break;
     await new Promise(r=>setTimeout(r,pollMs));
    }
    assert.equal(verified.state,'VERIFIED',JSON.stringify(verified));
    assert.equal(verified.result.observation.status,'PASSED');
    assert.equal(verified.review.body.decision,'EVIDENCE_ACCEPTED');
    assert.notEqual(verified.independent.id,verified.report.id);
   }
   const unavailable=await submit('approved');const cancelled=await unavailable.json();
   assert.equal((await request('/execution-jobs/'+cancelled.runId+'/cancel',tokenA,{})).status,200);
   assert.equal((await (await request('/execution-jobs/'+cancelled.runId)).json()).state,'BLOCKED');
  }
 }else{
  const mutable=await request('/runs',tokenA,{project:'approved'});
  assert.equal(mutable.status,403);assert.equal((await mutable.json()).error,'IMMUTABLE_EXECUTION_REQUIRED');
 }
 assert.equal((await request('/mobile-jobs',tokenA,{profileId:'unapproved'})).status,403);
 assert.equal((await request('/mobile-jobs/profiles',tokenA)).status,403);
 assert.equal((await request('/capabilities','forged')).status,401);
 if(!isolated) {
  const deletionPath='/account/deletion-request';
  assert.deepEqual(await (await request(deletionPath)).json(),{status:'NO_REQUEST'});
  assert.equal((await request(deletionPath,tokenA,{requestId:'fixture-request'})).status,400);
  const deletion=await request(deletionPath,tokenA,{requestId:'fixture-request',confirmation:'REQUEST_TESTLAB_DELETION'});
  assert.equal(deletion.status,202);
  const identified=await deletion.json();
  assert.equal(identified.status,'REQUESTED');
  assert.deepEqual(await (await request(deletionPath,tokenB)).json(),{status:'NO_REQUEST'});
  assert.equal((await request(deletionPath+'/'+identified.id+'/cancel',tokenB,{})).status,404);
  const withdrawal=await request(deletionPath+'/'+identified.id+'/cancel',tokenA,{});
  assert.equal(withdrawal.status,200);
  assert.equal((await withdrawal.json()).status,'CANCELLED');
  const formal=await request('/formal-results/'+formalId);
  assert.equal(formal.status,200);
  assert.equal((await formal.json()).status,'BOUNDED_VERIFICATION_PASSED');
  assert.equal((await request('/formal-results/'+formalId,tokenB)).status,404);
  assert.equal((await request('/identity/session/revoke',tokenA,{sessionId:sessionB})).status,400);
  assert.equal((await request('/identity/session/revoke',tokenA,{})).status,200);
  assert.equal((await request('/identity/session/revoke',renewedA,{})).status,200);
  const revoked=await request('/runs/'+reportA,renewedA);
  assert.equal(revoked.status,401);
  assert.equal((await revoked.json()).error,'TESTLAB_SESSION_REVOKED');
  assert.equal((await request('/formal-results/'+formalId,renewedA)).status,401);
  assert.equal((await request('/runs/'+reportA,stillActive)).status,200);
  assert.equal((await request('/runs/'+reportB,tokenB)).status,200);
  const reopened=new ApiResources(db);
  try {
   assert.throws(()=>reopened.configureSessionRevocation(false),/Session revocation required/i);
   assert.equal(reopened.hasActiveSession(createHash('sha256').update(JSON.stringify([a,sessionA])).digest('hex')),false);
  } finally {reopened.close();}
  await publishGrants(2,[grants[1]]);
  assert.equal((await request('/runs/'+reportA,stillActive)).status,403,'Revoked Identity grant must lose access without restart');
  assert.equal((await request('/runs/'+reportB,tokenB)).status,200);
  await publishGrants(1,grants);
  const stale=await request('/runs/'+reportA);
  assert.equal(stale.status,503);
  assert.equal((await stale.json()).error,'GRANTS_UNAVAILABLE');
  await publishGrants(2,grants);
  assert.equal((await request('/runs/'+reportA)).status,503,'A conflicting policy must fail closed');
  await publishGrants(3,[]);
  assert.equal((await request('/runs/'+reportB,tokenB)).status,403);
  await publishGrants(4,[grants[1]]);
  assert.equal((await request('/runs/'+reportB,tokenB)).status,200);
 }
});
