import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomBytes} from 'node:crypto';
import {mkdtemp,mkdir,writeFile,readFile,readdir,chmod,chown,rm} from 'node:fs/promises';
import {spawn,spawnSync} from 'node:child_process';
import {once} from 'node:events';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {readProtectedConfig,requireProtectedDatabase} from '../src/protected-config.js';
import {loadServiceKey} from '../src/service-keys.js';
import {requireSeparatedServiceIdentity} from '../src/service-identity.js';
import {registerPythonProjectFixture} from '../src/vm-python-ast-runner.js';
import {signPythonToolchainApproval} from '../src/python-toolchain-trust.js';
import {createReviewedPythonRuntimeProfile} from '../src/python-runtime-reviewed-profile.js';
import {createPythonRuntimeRoleClient} from '../src/python-runtime-role-service.js';
import {createExecutionApi} from '../src/execution-api.js';
import {ApiResources} from '../src/api-resources.js';
import {maximumGuestMilliseconds} from '../src/execution-credits.js';
import {DurableExecution} from '../src/durable-execution.js';
import {openProtectedPythonController} from '../src/python-controller-config.js';
import {prepareManagedGrantDatabase} from '../src/managed-api-grants.js';
import {qualifyPythonCustomerHttp} from './python-customer-http-e2e.mjs';
const hash=value=>createHash('sha256').update(value).digest('hex');
const fingerprint=key=>hash(key.export({type:'spki',format:'der'}));
const keyBytes=key=>key.export({type:key.type==='private'?'pkcs8':'spki',format:'pem'});
const token=()=>randomBytes(32).toString('hex');
const clientOptions=(role,port,controllerToken)=>({role,port,token:controllerToken});
const identities={controllerUid:21003,workerUid:21001,reviewerUid:21002};

async function controller(path){
 // Match the protected server's creation policy before opening SQLite.
 process.umask(0o077);
 const config=await readProtectedConfig(path);requireSeparatedServiceIdentity(config,'controller');
 const collect=createPythonRuntimeRoleClient(config.worker),review=createPythonRuntimeRoleClient(config.reviewer);
 assert.notEqual(config.worker.token,config.reviewer.token);
 const {runtime,profiles}=await openProtectedPythonController({config,workspaceRoot:config.workspaceRoot,reportRoot:config.reportRoot,checkCapacity:()=>true});
 const {scope,revisionSha256}=config,profile=runtime.profiles[0];
 const principal={local:false,tenantId:scope.tenantId,userId:'controller-fixture',projects:[scope.projectId],permissions:['runs:read','runs:submit'],aal2:true};
 const journal=new DurableExecution(config.database,{profiles:runtime.profiles,scope});
 await prepareManagedGrantDatabase(config.resourcesDatabase,config.workspaceRoot);
 const resources=new ApiResources(config.resourcesDatabase);
 const api=createExecutionApi({journal,runtime,resources,profiles,creditMode:true,mayDispatch:async(authority,project)=>authority.tenantId===scope.tenantId&&project===scope.projectId,checkCapacity:()=>true,schedule:()=>{}});
 try{
  // Disposable synthetic credits exercise the existing admission and accounting
  // contract without Stripe, production Identity, real charges or deployment.
  const now=Date.now();
  assert.equal(resources.applyExecutionCreditEvent({id:'ci-entitlement',tenant:scope.tenantId,kind:'ENTITLEMENT',generation:1,expires:now+900000,spendLimit:maximumGuestMilliseconds*2,simultaneous:1}),true);
  assert.equal(resources.applyExecutionCreditEvent({id:'ci-credit',tenant:scope.tenantId,kind:'CREDIT',units:maximumGuestMilliseconds*2}),true);
  const offer=api.catalog(principal).profiles[0];assert.equal(offer.environmentId,'qemu-python-project-v1');
  const queued=await api.submit(principal,scope.projectId,'ci-approved',offer.approvalSha256,profile.id);
  assert.equal(resources.executionCreditUsage(scope.tenantId).held,maximumGuestMilliseconds);
  await api.pump();const completed=await api.get(principal,queued.runId);
  const job=journal.get(queued.runId),observation=job.result.observation;
  assert.equal(completed.state,'VERIFIED');assert.equal(completed.runtimeEvidence.kind,'reviewed-python-project');assert.equal(observation.status,'PASSED');
  assert.equal(resources.executionCreditUsage(scope.tenantId).spent,observation.report.meter.workerGuestMilliseconds);
  assert.equal(resources.executionCreditUsage(scope.tenantId).held,0);
  assert.equal((await api.submit(principal,scope.projectId,'ci-approved',offer.approvalSha256,profile.id)).runId,queued.runId);
  assert.equal(await api.get({...principal,tenantId:'foreign'},queued.runId),null);
  assert.equal(job.state,'VERIFIED');assert.equal(observation.report.behavior.testSummary.testsRun,2);
  assert.equal(observation.report.meter.billingAuthorized,false);assert.ok(observation.report.meter.workerGuestMilliseconds>0);
  const context={runId:job.runId,profileId:job.profileId,definitionSha256:job.definitionSha256,revisionSha256:job.revisionSha256};
  assert.deepEqual(await collect.lookup(context),{status:'RECORDED',result:observation.report.worker});
  assert.deepEqual(await review.lookup(context),{status:'RECORDED',result:observation.report.reviewer});
  assert.deepEqual(await collect(context),observation.report.worker);
  assert.deepEqual(await review(context),observation.report.reviewer);
  assert.equal(await journal.verifyStoredObservation({runId:job.runId,observation}),true);
  const bundle=await runtime.readBundle(job.runId),settlement=await runtime.settlementEvidence(observation,job,bundle);
  assert.equal(settlement.guestMilliseconds,observation.report.worker.body.guestMilliseconds);assert.equal(settlement.billingAuthorized,false);
  await requireProtectedDatabase(config.database,config.workspaceRoot);
  await requireProtectedDatabase(config.resourcesDatabase,config.workspaceRoot);
  const {runtime:recoveredRuntime}=await openProtectedPythonController({config:{...config,bundleRoot:config.recoveryBundleRoot},workspaceRoot:config.workspaceRoot,reportRoot:config.reportRoot,checkCapacity:()=>true});
  const recovered=await recoveredRuntime.recover(context);assert.deepEqual(recovered.observation,observation);assert.deepEqual(recovered.bundle,bundle);
  assert.equal(await recoveredRuntime.verifyStored(observation,job,recovered.bundle),true);
  await assert.rejects(createPythonRuntimeRoleClient({port:config.worker.port,token:config.reviewer.token})(context),/unavailable/);
  await assert.rejects(collect({...context,source:'not approved'}),/unavailable/);
  console.log('SEPARATED_PYTHON_PROJECT_ROLES_VERIFIED');
 }finally{await api.stop();journal.close();resources.close();}
 const http=await qualifyPythonCustomerHttp(config);assert.equal(http.status,'HTTP_GUEST_JOURNEY_VERIFIED');
 console.log('SEPARATED_PYTHON_HTTP_CUSTOMER_JOURNEY_VERIFIED');
}
if(process.argv[2]==='--controller'){
 await controller(process.argv[3]);
}else{
 if(process.getuid()!==0)throw Error('Separated account qualification requires root setup harness');
 const kernel=process.env.TESTLAB_PYTHON_KERNEL,initrd=process.env.TESTLAB_PYTHON_INITRD,manifestPath=process.env.TESTLAB_PYTHON_TOOLCHAIN_MANIFEST;
 if(!kernel||!initrd||!manifestPath)throw Error('Python VM artifacts required');
 const toolchainManifest=JSON.parse(await readFile(manifestPath,'utf8'));
 const root=await mkdtemp(join(tmpdir(),'testlab-python-separated-roles-'));await chmod(root,0o755);
 const children=[];
 try{
  const authority=generateKeyPairSync('ed25519'),worker=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519'),now=Date.now();
  const toolchainApproval=signPythonToolchainApproval({manifest:toolchainManifest,privateKey:authority.privateKey,approvalId:'python-separated-role-fixture',notBefore:now-1000,notAfter:now+600000});
  const sharedKey=join(root,'toolchain.pub'),workerPublicKey=join(root,'worker.pub'),reviewerPublicKey=join(root,'reviewer.pub');
  for(const [path,key] of [[sharedKey,authority.publicKey],[workerPublicKey,worker.publicKey],[reviewerPublicKey,reviewer.publicKey]]){await writeFile(path,keyBytes(key),{mode:0o444});await chmod(path,0o444);}
  const revisionSha256=hash('separated-python-project');
  const file=(path,text)=>({path,sourceSha256:hash(text),sourceBase64:Buffer.from(text).toString('base64')});
  const projectRequest={schemaVersion:1,revisionSha256,testModule:'tests.test_maths',files:[file('maths.py','def double(x): return x*2\n'),file('tests/__init__.py',''),file('tests/test_maths.py','from unittest import TestCase\nfrom maths import double\nclass Tests(TestCase):\n def test_one(self): self.assertEqual(double(2),4)\n def test_two(self): self.assertEqual(double(0),0)\n')]};
  const scope={tenantId:'separated-tenant',projectId:'separated-python'};
  const runtimeProject=registerPythonProjectFixture(Buffer.from(JSON.stringify(projectRequest)),{expectedTests:2});
  const profile={profileId:'python-remote-project',testId:'project-suite',environmentId:'qemu-python-ast-v1',scope,runtimeProject};
  const workerToken=token(),reviewerToken=token();
  async function privateDir(path,uid){await mkdir(path,{mode:0o700});await chown(path,uid,uid);return path;}
  async function privateFile(path,data,uid){await writeFile(path,data,{mode:0o600});await chown(path,uid,uid);return path;}
  async function launch(role,key,controllerToken){
   const uid=identities[role+'Uid'],dir=await privateDir(join(root,role),uid),sourceRoot=await privateDir(join(dir,'source'),uid);
   const workspaceRoot=await privateDir(join(dir,'workspace'),uid),reportRoot=await privateDir(join(dir,'reports'),uid);
   const privateKey=await privateFile(join(dir,'role.pem'),keyBytes(key.privateKey),uid);
   const requestFile=await privateFile(join(sourceRoot,'approved.json'),JSON.stringify(projectRequest),uid);
   const config=await privateFile(join(dir,'config.json'),JSON.stringify({...identities,role,sourceRoot,workspaceRoot,reportRoot,database:join(dir,'journal.sqlite'),privateKey,roleKeyId:fingerprint(key.publicKey),toolchainPublicKey:sharedKey,toolchainKeyId:fingerprint(authority.publicKey),toolchainManifest,toolchainApproval,kernel,initrd,controllerToken,profiles:[{...profile,requestFile}]}),uid);
   const child=spawn(process.execPath,[fileURLToPath(new URL('../src/python-runtime-role-main.js',import.meta.url))],{uid,gid:uid,env:{...process.env,TESTLAB_PYTHON_RUNTIME_ROLE_CONFIG:config},stdio:['ignore','pipe','pipe']});children.push(child);
   let stderr='';child.stderr.on('data',chunk=>stderr+=chunk.toString());
   const address=await new Promise((yes,no)=>{let output='';const timer=setTimeout(()=>no(Error('Role service timeout: '+stderr)),20000);child.once('exit',()=>{clearTimeout(timer);no(Error('Role service exited: '+stderr));});child.stdout.on('data',chunk=>{output+=chunk.toString();const line=output.split('\n').slice(0,-1).find(row=>row.includes('testlab-python-runtime-role'));if(line){clearTimeout(timer);yes(JSON.parse(line));}});});
   assert.equal(address.role,role);assert.equal(address.roleKeyId,fingerprint(key.publicKey));return {address,privateKey};
  }
  const left=await launch('worker',worker,workerToken),right=await launch('reviewer',reviewer,reviewerToken);
  for(const [uid,path] of [[identities.workerUid,right.privateKey],[identities.reviewerUid,left.privateKey],[identities.controllerUid,left.privateKey],[identities.controllerUid,right.privateKey]]){
   const denied=spawnSync(process.execPath,['--input-type=module','-e','import {readFile} from "node:fs/promises";try{await readFile(process.argv.at(-1))}catch(e){process.stdout.write(e.code);process.exit(1)}',path],{uid,gid:uid,encoding:'utf8'});
   assert.equal(denied.status,1);assert.match(denied.stdout,/EACCES/);
  }
  const controllerDir=await privateDir(join(root,'controller'),identities.controllerUid);
  const controllerSource=await privateDir(join(controllerDir,'source'),identities.controllerUid),controllerWorkspace=await privateDir(join(controllerDir,'submitted'),identities.controllerUid),controllerReports=await privateDir(join(controllerDir,'reports'),identities.controllerUid);
  const controllerRequest=await privateFile(join(controllerSource,'approved.json'),JSON.stringify(projectRequest),identities.controllerUid);
  const controllerConfig=await privateFile(join(controllerDir,'config.json'),JSON.stringify({...identities,profiles:[{...profile,requestFile:controllerRequest}],sourceRoot:controllerSource,workspaceRoot:controllerWorkspace,reportRoot:controllerReports,toolchainManifest,scope,revisionSha256,worker:clientOptions('worker',left.address.port,workerToken),reviewer:clientOptions('reviewer',right.address.port,reviewerToken),workerPublicKey,reviewerPublicKey,workerKeyId:fingerprint(worker.publicKey),reviewerKeyId:fingerprint(reviewer.publicKey),database:join(controllerDir,'execution.sqlite'),resourcesDatabase:join(controllerDir,'credits.sqlite'),bundleRoot:join(controllerDir,'bundles'),recoveryBundleRoot:join(controllerDir,'recovered-bundles')}),identities.controllerUid);
  const child=spawn(process.execPath,[fileURLToPath(import.meta.url),'--controller',controllerConfig],{uid:identities.controllerUid,gid:identities.controllerUid,stdio:['ignore','pipe','pipe']});children.push(child);
  let out='',err='';child.stdout.on('data',b=>out+=b.toString());child.stderr.on('data',b=>err+=b.toString());
  const timer=setTimeout(()=>child.kill('SIGKILL'),360000);const [code]=await once(child,'exit');clearTimeout(timer);
  if(code!==0){for(const name of ['worker','reviewer']){const dir=join(root,name,'reports');for(const file of (await readdir(dir).catch(()=>[])).slice(-2)){try{const report=JSON.parse(await readFile(join(dir,file),'utf8'));console.error(JSON.stringify({fixtureRole:name,status:report.status,error:report.evidence?.error,guestTail:report.evidence?.serialStdout?.slice(-2500),stderr:report.evidence?.serialStderr?.slice(-1000)}));}catch{}}}}
  assert.equal(code,0,err);assert.match(out,/SEPARATED_PYTHON_PROJECT_ROLES_VERIFIED/);assert.match(out,/SEPARATED_PYTHON_HTTP_CUSTOMER_JOURNEY_VERIFIED/);
 }finally{
  await Promise.all(children.filter(child=>child.exitCode===null&&child.signalCode===null).map(async child=>{const finished=once(child,'exit');child.kill('SIGTERM');const timer=setTimeout(()=>child.kill('SIGKILL'),10000);try{await finished;}finally{clearTimeout(timer);}}));
  await rm(root,{recursive:true,force:true});
 }
}
