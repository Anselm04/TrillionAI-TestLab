import http from 'node:http';
import { basename, dirname, join, resolve } from 'node:path';
import {lstat,mkdir,realpath} from 'node:fs/promises';
import { executeRun, readStoredReport } from './core.js';
import { compareRunReports } from './report-comparison.js';
import { catalogCapabilities } from './capability-registry.js';
import { catalogLanguageCapabilities } from './language-capabilities.js';
import { appForgeQualificationTemplate } from './appforge-qualification.js';
import { createTestkubeClient } from './testkube-client.js';
import { DurableDeviceLeases } from './durable-device-leases.js';
import {createReviewerClient} from './reviewer-service.js';
import { MobileJobs, MobileAdmissionError } from './mobile-jobs.js';
import { createRackTransport } from './rack-transport.js';
import { RackCoordinator } from './rack-coordinator.js';
import { inspectDeviceFarm } from './device-farm-status.js';
import {createApiAccess,requirePermission,AccessError} from './api-access.js';
import {ApiResources,managedRackRequestLimit} from './api-resources.js';
import {readJsonBody} from './http-boundary.js';
import {executeImmutableNodeRun} from './immutable-node-runner.js';
import {executeBudgetedRun} from './budgeted-run.js';
import {inspectHostCapacity} from './host-resource-gate.js';
import {executeVmNodeRun,nodeGuestArguments,guestFileDigest} from './vm-node-runner.js';
import {DurableExecution} from './durable-execution.js';
import {createNodeProfileRuntime} from './node-profile-runtime.js';
import {openProtectedPythonController} from './python-controller-config.js';
import {createExecutionApi} from './execution-api.js';
import {createNodeReviewClient} from './node-review-transport.js';
import {createNodeWorkerClient} from './node-worker-transport.js';
import {readProtectedConfig,requireProtectedDatabase} from './protected-config.js';
import {loadServiceKey} from './service-keys.js';
import {requireSeparatedServiceIdentity} from './service-identity.js';
import {openManagedApiGrants,prepareManagedGrantDatabase} from './managed-api-grants.js';
import {requireAccountDeletionAccess} from './account-deletion-requests.js';
import {openFormalResultsCatalog} from './formal-results-catalog.js';

const host = process.env.TESTLAB_HOST || '127.0.0.1';
const port = Number(process.env.PORT || 8787);
const workspaceRoot = resolve(process.env.TESTLAB_WORKSPACE_ROOT || '../examples');
const reportRoot = resolve(process.env.TESTLAB_REPORT_ROOT || './reports');
const token = process.env.TESTLAB_TOKEN;
const authMode=process.env.TESTLAB_AUTH_MODE||'local';
const grantPath=process.env.TESTLAB_ACCESS_GRANTS_FILE;
const database=process.env.TESTLAB_API_DB ? resolve(process.env.TESTLAB_API_DB) : null;
const creditMode=process.env.TESTLAB_EXECUTION_CREDITS==='1';
const nodeExecutionPath=process.env.TESTLAB_NODE_EXECUTION_CONFIG;
const pythonExecutionPath=process.env.TESTLAB_PYTHON_EXECUTION_CONFIG;
if(nodeExecutionPath&&pythonExecutionPath)throw Error('Choose one protected reviewed execution runtime');
if(process.env.TESTLAB_EXECUTION_CREDITS!==undefined && !creditMode)throw Error('Invalid execution credit mode');
if(creditMode&&(!grantPath||!(nodeExecutionPath||pythonExecutionPath)))throw Error('Execution credits require managed Identity and durable execution');
const sessionRevocation=process.env.TESTLAB_IDENTITY_SESSION_REVOCATION==='1';
if(process.env.TESTLAB_IDENTITY_SESSION_REVOCATION!==undefined && !sessionRevocation)throw Error('Invalid Identity session revocation mode');
if(sessionRevocation&&!grantPath)throw Error('Session revocation requires managed Identity grants');
if(pythonExecutionPath&&(!creditMode||authMode!=='identity'||!grantPath||!sessionRevocation||!database))throw Error('Protected Python execution requires managed Identity, session revocation and execution credits');
if(authMode==='identity'&&!database)throw Error('Identity mode requires a persistent ownership and admission database');
if(grantPath && (authMode!=='identity'||process.env.TESTLAB_ACCESS_GRANTS!==undefined)) {
 throw Error('Managed grants require Identity mode and one grant source');
}
const managedMobile=process.env.TESTLAB_MANAGED_MOBILE_JOBS==='1';
const mobileLimit=process.env.TESTLAB_MOBILE_TENANT_LIMIT;
if(mobileLimit!==undefined&&(!managedMobile||!/^([1-9][0-9]?|100)$/.test(mobileLimit)))
 throw Error('Invalid managed mobile tenant limit');
if(process.env.TESTLAB_MANAGED_MOBILE_JOBS!==undefined&&(!managedMobile||
   authMode!=='identity'||!grantPath||!sessionRevocation||!database||!process.env.TESTLAB_MOBILE_JOB_DB||
   !process.env.TESTLAB_RACK_DB||!process.env.TESTLAB_RACK_HOSTS)){
 throw Error('Managed mobile execution requires Identity grants, session revocation and a dedicated rack');
}
// Check both names before SQLite can create, overwrite or unlink either
// database's sidecars. The journal writes while the API transaction is open.
const executionConfig=nodeExecutionPath||pythonExecutionPath
 ?await readProtectedConfig(nodeExecutionPath||pythonExecutionPath):null;
if(process.env.TESTLAB_MOBILE_JOB_DB){
 process.umask(0o077);
 const mobile=[process.env.TESTLAB_MOBILE_JOB_DB,process.env.TESTLAB_RACK_DB];
 const names=new Set();
 for(const path of [...mobile,database,executionConfig?.database,process.env.TESTLAB_DEVICE_DB].filter(Boolean)){
  await requireProtectedDatabase(path,workspaceRoot);
  for(const base of [path,path+'.supervisor-lock']){
   for(const suffix of ['','-shm','-wal','-journal']){
    if(names.has(base+suffix))throw Error('Separate mobile state databases required');
    names.add(base+suffix);
   }
  }
 }
}
if(executionConfig){
 if(!database)throw Error('Durable reviewed execution requires persistent API resources');
 const {profiles,database:journal}=executionConfig;
 if(!Array.isArray(profiles)||!profiles.length||typeof journal!=='string'||resolve(journal)!==journal)throw Error('Registered reviewed profiles and journal required');
 await requireProtectedDatabase(journal,workspaceRoot);
 const api=join(await realpath(dirname(database)),basename(database));
 const files=path=>[path,path+'-wal',path+'-shm',path+'-journal'];
 const reserved=new Set([...files(journal),...files(journal+'.supervisor-lock')]);
 if(files(api).some(path=>reserved.has(path)))throw Error('Separate API and execution databases required');
 // A local API path may refer to an existing file. Refuse aliases before
 // opening it, including a dangling link to the future journal.
 const existing=path=>lstat(path,{bigint:true}).catch(error=>{
  if(error.code!=='ENOENT')throw error;
  return null;
 });
 const [state,log]=await Promise.all([existing(api),existing(journal)]);
 if(state?.isSymbolicLink()||(state&&log&&state.dev===log.dev&&state.ino===log.ino))
  throw Error('Separate API and execution databases required');
}
if(grantPath)await prepareManagedGrantDatabase(database,workspaceRoot);
const resources=database?new ApiResources(database):null;
resources?.assertGrantSource(Boolean(grantPath));
resources?.configureSessionRevocation(sessionRevocation);
const managedGrants=grantPath?await openManagedApiGrants({path:grantPath,workspaceRoot,resources}):null;
const accountRequests=process.env.TESTLAB_ACCOUNT_DELETION_REQUESTS==='1';
if(accountRequests&&!managedGrants)throw Error('Account deletion requests require managed Identity grants');
const access=createApiAccess({mode:authMode,localToken:token,host,
 identityOrigin:process.env.TESTLAB_IDENTITY_ORIGIN,publishableKey:process.env.TESTLAB_IDENTITY_PUBLISHABLE_KEY,
 grants:JSON.parse(process.env.TESTLAB_ACCESS_GRANTS||'[]'),loadGrants:managedGrants?.loadGrants,requireSessionId:sessionRevocation});
const mayDispatch=managedGrants?async (authority,project)=>{
 if(await managedGrants.mayDispatch(authority,project)!==true)return false;
 return !sessionRevocation||resources.hasActiveSession(authority.sessionSha256);
}:undefined;
const formalPath=process.env.TESTLAB_FORMAL_RESULTS_CONFIG;
if(formalPath&&!managedGrants)throw Error('Formal result access requires managed Identity grants');
const formalCatalog=formalPath?await openFormalResultsCatalog({path:formalPath,workspaceRoot}):null;
if(access.mode==='identity'){
 await mkdir(reportRoot,{recursive:true,mode:0o700});
 if(process.env.TESTLAB_SNAPSHOT_ROOT)await mkdir(resolve(process.env.TESTLAB_SNAPSHOT_ROOT),{recursive:true,mode:0o700});
}
const trustedProjects=new Map();
for(const p of JSON.parse(process.env.TESTLAB_TRUSTED_PROJECTS||'[]')){
 const engine=p?.engine??'docker-node';
 if(!p||typeof p.project!=='string'||trustedProjects.has(p.project)||!(/^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$/).test(p.project)||!(/^[a-f0-9]{64}$/).test(p.revisionSha256??'')||!['docker-node','qemu-node'].includes(engine)||(engine==='docker-node'&&!(/^[a-zA-Z0-9][a-zA-Z0-9./:_-]{0,200}@sha256:[a-f0-9]{64}$/).test(p.image??'')))throw Error('Invalid trusted project profile');
 trustedProjects.set(p.project,Object.freeze({...p,engine}));
}
const vmPolicy={kernel:process.env.TESTLAB_VM_KERNEL,initrd:process.env.TESTLAB_VM_INITRD,
 kernelSha256:process.env.TESTLAB_VM_KERNEL_SHA256,initrdSha256:process.env.TESTLAB_VM_INITRD_SHA256,
 acceleration:process.env.TESTLAB_VM_ACCELERATION||'tcg',testTimeoutMs:Number(process.env.TESTLAB_VM_TEST_TIMEOUT_MS||30000)};
if([...trustedProjects.values()].some(p=>p.engine==='qemu-node')){
 if(!process.env.TESTLAB_SNAPSHOT_ROOT)throw Error('VM profiles require a private snapshot root');
 nodeGuestArguments({...vmPolicy,payload:'/operator-policy-validation.iso',challenge:'a'.repeat(64),revisionSha256:'b'.repeat(64)});
 if(await guestFileDigest(vmPolicy.kernel,{maxBytes:32*1024*1024})!==vmPolicy.kernelSha256||await guestFileDigest(vmPolicy.initrd)!==vmPolicy.initrdSha256)throw Error('Pinned VM configuration mismatch');
}
const approvedDevices=(process.env.TESTLAB_DEVICE_ALLOWLIST||'').split(',').map(x=>x.trim()).filter(Boolean);
const farmEnabled=approvedDevices.length>0&&!!process.env.TESTLAB_DEVICE_DB;
const leases=farmEnabled?new DurableDeviceLeases(resolve(process.env.TESTLAB_DEVICE_DB)):null;
let stopping=false;
const mobileAccess=principal=>managedMobile&&!principal.local&&principal.aal2===true&&
 principal.permissions.includes('mobile:submit')&&principal.permissions.includes('mobile:read');
// A client can delay completing a POST body. Re-evaluate the active policy
// after the last asynchronous read before mutating or releasing queue state.
async function currentMobilePrincipal(principal){
 const grant=(await managedGrants.loadGrants()).get(principal.userId);
 if(stopping)throw new AccessError(503,'API_STOPPING');
 if(!resources.hasActiveSession(principal.sessionSha256)||principal.expiresAt<=Date.now())
  throw new AccessError(401,'SESSION_EXPIRED_OR_REVOKED');
 if(!grant||grant.tenantId!==principal.tenantId||!mobileAccess({...principal,...grant}))
  throw new AccessError(403,'MOBILE_PROFILE_GRANTS_REQUIRED');
 return {...principal,...grant};
}
const rack=process.env.TESTLAB_RACK_DB?new RackCoordinator(resolve(process.env.TESTLAB_RACK_DB)):null;
const jobs=process.env.TESTLAB_MOBILE_JOB_DB?new MobileJobs(resolve(process.env.TESTLAB_MOBILE_JOB_DB),{
 profiles:JSON.parse(process.env.TESTLAB_MOBILE_PROFILES||'[]'),
 ...(managedMobile?{managed:{tenantLimit:mobileLimit===undefined?undefined:Number(mobileLimit),async mayDispatch(authority,project){
   if(!authority||!Number.isSafeInteger(authority.expiresAt))return false;
   const current=await currentMobilePrincipal(authority);
   return current.projects.includes(project)&&resources.owns('mobile',authority.jobId,current.tenantId);
 }}}:{}),
 workerPublicKey:await loadServiceKey(process.env.TESTLAB_WORKER_PUBLIC_KEY),
 reviewerPublicKey:await loadServiceKey(process.env.TESTLAB_REVIEWER_PUBLIC_KEY),
 issueChallenge:createReviewerClient({port:Number(process.env.TESTLAB_REVIEW_PORT||8789),token:process.env.TESTLAB_SCHEDULER_TOKEN,role:'scheduler'})
}):null;
let mobileTransport;
if(jobs){
 if(!rack||!process.env.TESTLAB_RACK_HOSTS)throw Error('Mobile jobs require rack and host configuration');
 const hosts=JSON.parse(process.env.TESTLAB_RACK_HOSTS);
 if(hosts.some(h=>h.token===process.env.TESTLAB_SCHEDULER_TOKEN))throw Error('Separate scheduler and rack credentials required');
 mobileTransport=createRackTransport({rack,jobs,hosts,accepting:()=>!stopping});
}
const testkube = process.env.TESTLAB_TESTKUBE_ORIGIN ? createTestkubeClient({origin:process.env.TESTLAB_TESTKUBE_ORIGIN,approvedTests:(process.env.TESTLAB_TESTKUBE_TESTS||'').split(',').map(x=>x.trim()).filter(Boolean)}) : null;
let active = false;
let executionApi=null,executionJournal=null,isolatedWorkerMode=false;
if(executionConfig&&pythonExecutionPath){
 process.umask(0o077);
 const config=executionConfig;
 await requireProtectedDatabase(config.database,workspaceRoot);
 isolatedWorkerMode=true;
 const checkCapacity=async()=>{
  if(active)return false;
  for(const path of [workspaceRoot,reportRoot,config.sourceRoot,config.bundleRoot])if(!(await inspectHostCapacity({path,minFreeMiB:2048,minDiskMiB:3072})).ready)return false;
  return true;
 };
 const {runtime,profiles}=await openProtectedPythonController({config,workspaceRoot,reportRoot,checkCapacity});
 executionJournal=new DurableExecution(config.database,{profiles:runtime.profiles,scope:runtime.scope});
 executionApi=createExecutionApi({journal:executionJournal,runtime,resources,profiles,checkCapacity,mayDispatch,creditMode});
}else if(executionConfig){
 process.umask(0o077);
 const config=executionConfig;
 await requireProtectedDatabase(config.database,workspaceRoot);
 const remote=['workerPort','workerToken','workerPublicKey','workerUid','controllerUid','reviewerUid'].some(k=>Object.hasOwn(config,k));
 if(remote){
  requireSeparatedServiceIdentity(config,'controller');
  isolatedWorkerMode=true;
  if(Object.hasOwn(config,'workerPrivateKey')||config.workerToken===config.controllerToken)
   throw Error('Exclusive remote worker identity and credentials required');
 }
 if(creditMode&&!remote)throw Error('Execution credits require separated remote workers');
 // Customer-submission profiles may only execute under dedicated worker
 // identities. Local development profiles cannot authorize hostile intake.
 if(config.profiles.some(p=>typeof p?.id==='string'&&p.id.startsWith('submission-'))&&!remote)
  throw Error('Customer submission profiles require separated remote workers');
 const workerOptions=remote?{
  workerPublicKey:await loadServiceKey(config.workerPublicKey),
  dispatchWorker:createNodeWorkerClient({port:config.workerPort,token:config.workerToken})
 }:{workerPrivateKey:await loadServiceKey(config.workerPrivateKey,{privateKey:true})};
 const checkCapacity=async()=>{
  if(active)return false;
  for(const path of [workspaceRoot,reportRoot,config.snapshotRoot,config.bundleRoot])if(!(await inspectHostCapacity({path,minFreeMiB:2048,minDiskMiB:3072})).ready)return false;
  return true;
 };
 const runtime=await createNodeProfileRuntime({requireExecutionContext:true,profiles:config.profiles,workspaceRoot,reportRoot,snapshotRoot:config.snapshotRoot,bundleRoot:config.bundleRoot,
  ...workerOptions,reviewerPublicKey:await loadServiceKey(config.reviewerPublicKey),
  review:createNodeReviewClient({port:config.reviewerPort,token:config.controllerToken}),checkCapacity});
 executionJournal=new DurableExecution(config.database,{profiles:runtime.profiles});
 executionApi=createExecutionApi({journal:executionJournal,runtime,resources,profiles:config.profiles,
  checkCapacity,mayDispatch,creditMode});
}else resources?.configureExecutionCredits(false);
// Bound admitted HTTP requests while serializing engine submission calls.
// Kubernetes workloads can execute concurrently after submission returns.
let testkubeAdmitted = 0;
let testkubeSubmissionTail = Promise.resolve();
function send(res, code, data) { if(res.destroyed||res.writableEnded)return;res.writeHead(code, { 'content-type': 'application/json', 'cache-control': 'no-store','x-content-type-options':'nosniff' }); res.end(JSON.stringify(data)); }
const owns=(principal,kind,id)=>principal.local||resources?.owns(kind,id,principal.tenantId)===true;
let admitted=0;
const server = http.createServer({requestTimeout:15000,headersTimeout:5000,maxHeaderSize:12288},async (req, res) => {
 if(stopping||admitted>=32){res.setHeader('retry-after','1');return send(res,503,{error:'API_BUSY'});}
 admitted++;
 try{
  if (req.url === '/health' && req.method === 'GET') return send(res, 200, { ok: true, service: 'TrillionAI-TestLab', version: '0.1.0' });
  const principal=await access.authenticate(req.headers.authorization);
  resources?.admit(principal.tenantId,managedMobile?{limit:managedRackRequestLimit(req.method,req.url)}:undefined);
  if(req.url==='/identity/session/revoke'&&req.method==='POST'){
   if(!sessionRevocation)return send(res,503,{error:'TESTLAB_SESSION_REVOCATION_NOT_CONFIGURED'});
   const body=await readJsonBody(req);
   if(Object.keys(body).length!==0)throw new AccessError(400,'EMPTY_REVOCATION_REQUEST_REQUIRED');
   resources.revokeSession(principal.sessionSha256);
   executionApi?.wake();
   return send(res,200,{status:'REVOKED'});
  }
  if(sessionRevocation&&!resources.hasActiveSession(principal.sessionSha256))throw new AccessError(401,'TESTLAB_SESSION_REVOKED');
  if (req.url === '/capabilities' && req.method === 'GET') {
    return send(res,200,{schemaVersion:1,scope:'DECLARED_LOCAL_RUNNER',domains:catalogCapabilities(),productionReady:false,
      supportsManagedMobileJobs:mobileAccess(principal)&&jobs.managedCatalog(principal).profiles.length>0,
      usesExecutionCredits:creditMode,supportsSessionRevocation:sessionRevocation,
      supportsAccountDeletionRequests:accountRequests&&!principal.local&&principal.aal2===true&&principal.permissions.includes('account:erasure'),
      supportsFormalResults:Boolean(formalCatalog),
      supportsDirectNodeRuns:!isolatedWorkerMode&&principal.permissions.includes('runs:submit')&&
        (principal.local||Boolean(process.env.TESTLAB_SNAPSHOT_ROOT)&&[...trustedProjects.keys()].some(project=>principal.projects===null||principal.projects?.includes(project)))});
  }
  if(req.url==='/capabilities/reviewed'&&req.method==='GET'){
   requirePermission(principal,'runs:read');
   if(!executionApi)return send(res,503,{error:'DURABLE_EXECUTION_NOT_CONFIGURED'});
   return send(res,200,executionApi.catalog(principal));
  }
  if(req.url==='/account/deletion-request'&&['GET','POST'].includes(req.method)){
   requireAccountDeletionAccess(principal);
   if(!accountRequests)return send(res,503,{error:'ACCOUNT_REQUESTS_NOT_CONFIGURED'});
   if(req.method==='GET'){
    const result=resources.getAccountDeletion(principal);
    return send(res,200,result??{status:'NO_REQUEST'});
   }
   const body=await readJsonBody(req);
   if(Object.keys(body).length!==2||body.confirmation!=='REQUEST_TESTLAB_DELETION'||typeof body.requestId!=='string'){
    throw new AccessError(400,'ACCOUNT_DELETION_CONFIRMATION_REQUIRED');
   }
   return send(res,202,resources.requestAccountDeletion(principal,body.requestId));
  }
  const deletionCancel=/^\/account\/deletion-request\/([0-9a-f-]{36})\/cancel$/.exec(req.url||'');
  if(deletionCancel&&req.method==='POST'){
   requireAccountDeletionAccess(principal);
   if(!accountRequests)return send(res,503,{error:'ACCOUNT_REQUESTS_NOT_CONFIGURED'});
   const body=await readJsonBody(req);
   if(Object.keys(body).length!==0)throw new AccessError(400,'EMPTY_CANCELLATION_REQUEST_REQUIRED');
   const result=resources.cancelAccountDeletion(principal,deletionCancel[1]);
   return send(res,result?200:404,result??{error:'NOT_FOUND'});
  }
  if (req.url === '/languages' && req.method === 'GET') {
    return send(res,200,catalogLanguageCapabilities());
  }
  const languageTraceMatch=/^\/languages\/([a-z0-9][a-z0-9-]{0,63})\/requirements$/.exec(req.url||'');
  if(languageTraceMatch&&req.method==='GET'){
    requirePermission(principal,'runs:read');
    const {languageRequirementTrace}=await import('./language-requirement-trace.js');
    let trace;
    try{trace=languageRequirementTrace({languageId:languageTraceMatch[1]});}
    catch(error){if(error instanceof TypeError)throw new AccessError(404,'LANGUAGE_NOT_REGISTERED');throw error;}
    return send(res,200,trace);
  }
  // Read-only strategy selection for a requested immutable revision. No
  // source, commands, tool execution, credit hold or customer authorization.
  if(req.url==='/languages/verification-strategy'&&req.method==='POST'){
    requirePermission(principal,'runs:read');
    const input=await readJsonBody(req,{maxBytes:1024});
    const {planLanguageVerificationStrategy}=await import('./language-verification-strategy.js');
    let plan;
    try{plan=planLanguageVerificationStrategy(input);}
    catch(error){if(error instanceof TypeError)throw new AccessError(400,'INVALID_LANGUAGE_STRATEGY_REQUEST');throw error;}
    return send(res,200,plan);
  }
  if (req.url === '/qualification/templates/appforge' && req.method === 'GET') {
    return send(res,200,appForgeQualificationTemplate());
  }
  const formalMatch=/^\/formal-results\/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/.exec(req.url||'');
  if(formalMatch&&req.method==='GET'){
   requirePermission(principal,'runs:read');
   if(!formalCatalog)return send(res,503,{error:'FORMAL_RESULTS_NOT_CONFIGURED'});
   const report=await formalCatalog.get(principal,formalMatch[1]);
   return send(res,report?200:404,report??{error:'NOT_FOUND'});
  }
  const usageBefore=/^\/execution-usage\/before\/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/.exec(req.url||'');
  if((req.url==='/execution-usage'||usageBefore)&&req.method==='GET'){
   requirePermission(principal,'usage:read');
   if(!creditMode)return send(res,503,{error:'EXECUTION_CREDITS_NOT_CONFIGURED'});
   const usage=resources.executionCreditUsage(principal.tenantId,Date.now(),usageBefore?.[1]);
   return send(res,usage?200:404,usage??{error:'EXECUTION_ENTITLEMENT_REQUIRED'});
  }
  if(req.url==='/execution-jobs/recent'&&req.method==='GET'){
   requirePermission(principal,'runs:read');
   if(!executionApi)return send(res,503,{error:'DURABLE_EXECUTION_NOT_CONFIGURED'});
   return send(res,200,executionApi.recent(principal));
  }
  if(req.url==='/execution-jobs'&&req.method==='POST'){
   requirePermission(principal,'runs:submit');
   if(!executionApi)return send(res,503,{error:'DURABLE_EXECUTION_NOT_CONFIGURED'});
   const body=await readJsonBody(req);
   const allowed=creditMode?['project','requestId']:['project'];
   if(Object.hasOwn(body,'approvalSha256'))allowed.push('approvalSha256');
   if(Object.hasOwn(body,'profileId'))allowed.push('profileId');
   if(Object.keys(body).length!==allowed.length||allowed.some(key=>typeof body[key]!=='string')) {
    throw new AccessError(400,creditMode?'PROJECT_AND_REQUEST_ID_REQUIRED':'PROJECT_REQUIRED');
   }
   return send(res,202,await executionApi.submit(principal,body.project,body.requestId,body.approvalSha256,body.profileId));
  }
  const executionMatch=/^\/execution-jobs\/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(\/cancel)?$/.exec(req.url||'');
  if(executionMatch&&((req.method==='GET'&&!executionMatch[2])||(req.method==='POST'&&executionMatch[2]))){
   requirePermission(principal,executionMatch[2]?'runs:submit':'runs:read');
   if(!executionApi)return send(res,503,{error:'DURABLE_EXECUTION_NOT_CONFIGURED'});
   const result=executionMatch[2]?executionApi.cancel(principal,executionMatch[1]):await executionApi.get(principal,executionMatch[1]);
   return send(res,result?200:404,result??{error:'NOT_FOUND'});
  }
  if (req.url === '/device-farm' && req.method === 'GET') {
    requirePermission(principal,'farm:read');
    if(rack){try{return send(res,200,{status:'RACK_SNAPSHOT',devices:rack.inventory(),productionReady:false});}catch{return send(res,503,{status:'INFRASTRUCTURE_ERROR',devices:[],productionReady:false});}}
    if(!farmEnabled)return send(res,200,{status:'NOT_CONFIGURED',devices:[],productionReady:false});
    try{return send(res,200,await inspectDeviceFarm({approvedDevices,leases}));}
    catch{return send(res,503,{status:'INFRASTRUCTURE_ERROR',devices:[],productionReady:false});}
  }
  if(req.url==='/managed-mobile-jobs'||req.url?.startsWith('/managed-mobile-jobs/')){
   if(!mobileAccess(principal))throw new AccessError(403,'MOBILE_PROFILE_GRANTS_REQUIRED');
   if(req.url==='/managed-mobile-jobs/profiles'&&req.method==='GET')
    return send(res,200,jobs.managedCatalog(principal));
   const recent=/^\/managed-mobile-jobs\/recent\/([a-f0-9]{64})$/.exec(req.url);
   if(recent&&req.method==='GET'){
    const history=jobs.recentManaged(principal,recent[1]);
    if(!history)return send(res,404,{error:'NOT_FOUND'});
    // Unknown API ownership after an interrupted admission must not
    // disclose a job or make a partial list appear complete.
    if(history.jobs.some(job=>!resources.owns('mobile',job.jobId,principal.tenantId)))
     throw new AccessError(503,'MOBILE_HISTORY_UNAVAILABLE');
    return send(res,200,history);
   }
   if(req.url==='/managed-mobile-jobs'&&req.method==='POST'){
    const body=await readJsonBody(req);
    const keys=Object.keys(body).sort();
    if(keys.length!==3||keys.join()!=='definitionSha256,profileId,requestId'||keys.some(k=>typeof body[k]!=='string'))
     throw new AccessError(400,'INVALID_MOBILE_APPROVAL');
    const job=jobs.submitManaged(await currentMobilePrincipal(principal),body);
    // Durable ownership in the queue precedes the API index. The dispatch
    // fence also requires this separate index to have committed.
    resources.bind('mobile',job.jobId,principal.tenantId);
    return send(res,202,job);
   }
   const target=/^\/managed-mobile-jobs\/([0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})(\/cancel)?$/.exec(req.url);
   if(!target||req.method!==(target[2]?'POST':'GET')||!resources.owns('mobile',target[1],principal.tenantId))
    return send(res,404,{error:'NOT_FOUND'});
   // Hide other subjects' jobs before reporting any body validation errors.
   const visible=jobs.getManaged(principal,target[1]);
   if(!visible)return send(res,404,{error:'NOT_FOUND'});
   if(!target[2])return send(res,200,visible);
   if(Object.keys(await readJsonBody(req)).length!==0)throw new AccessError(400,'EMPTY_CANCEL_REQUEST_REQUIRED');
   const job=jobs.cancelManaged(await currentMobilePrincipal(principal),target[1]);
   return send(res,job?200:404,job??{error:'NOT_FOUND'});
  }
  if(managedMobile&&(req.url==='/mobile-jobs'||req.url?.startsWith('/mobile-jobs/')))
   throw new AccessError(403,'MOBILE_PROFILE_GRANTS_REQUIRED');
  if(req.url==='/mobile-jobs/profiles'&&req.method==='GET'){
    requirePermission(principal,'mobile:read');
    requirePermission(principal,'mobile:submit');
    if(!principal.local)throw new AccessError(403,'MOBILE_PROFILE_GRANTS_REQUIRED');
    if(!jobs)return send(res,503,{error:'MOBILE_JOBS_NOT_CONFIGURED'});
    return send(res,200,jobs.catalog());
  }
  if(req.url==='/mobile-jobs'&&req.method==='POST'){
    requirePermission(principal,'mobile:submit');
    if(!principal.local)throw new AccessError(403,'MOBILE_PROFILE_GRANTS_REQUIRED');
    if(!jobs)return send(res,503,{error:'MOBILE_JOBS_NOT_CONFIGURED'});
    try{
      const body=await readJsonBody(req);
      if(!body||typeof body.profileId!=='string')return send(res,400,{error:'PROFILE_REQUIRED'});
      const keys=Object.keys(body).sort();
      const approved=keys.length===3&&keys.join() === 'definitionSha256,profileId,requestId';
      if(!approved&&keys.length!==1)return send(res,400,{error:'PROFILE_REQUIRED'});
      const job=jobs.submit(body.profileId,approved?body:undefined);
      resources?.bind('mobile',job.jobId,principal.tenantId);
      return send(res,202,job);
    }catch(e){
      if(e instanceof AccessError)throw e;
      if(e instanceof MobileAdmissionError)return send(res,e.status,{error:e.code});
      return send(res,400,{error:'REQUEST_REJECTED'});
    }
  }
  const mobileCancel=/^\/mobile-jobs\/([0-9a-f-]{36})\/cancel$/.exec(req.url||'');
  if(mobileCancel&&req.method==='POST'){
    requirePermission(principal,'mobile:submit');
    if(!principal.local)throw new AccessError(403,'MOBILE_PROFILE_GRANTS_REQUIRED');
    if(!owns(principal,'mobile',mobileCancel[1]))return send(res,404,{error:'NOT_FOUND'});
    if(Object.keys(await readJsonBody(req)).length!==0)throw new AccessError(400,'EMPTY_CANCEL_REQUEST_REQUIRED');
    const job=jobs?.cancel(mobileCancel[1]);
    return send(res,job?200:404,job??{error:'NOT_FOUND'});
  }
  const mobileMatch=/^\/mobile-jobs\/([0-9a-f-]{36})$/.exec(req.url||'');
  if(mobileMatch&&req.method==='GET'){
    requirePermission(principal,'mobile:read');
    if(!owns(principal,'mobile',mobileMatch[1]))return send(res,404,{error:'NOT_FOUND'});
    const job=jobs?.get(mobileMatch[1]);return send(res,job?200:404,job??{error:'NOT_FOUND'});
  }
  if (req.url === '/testkube/executions' && req.method === 'POST') {
    requirePermission(principal,'runs:submit');
    if(!principal.local)throw new AccessError(403,'ENGINE_PROFILE_GRANTS_REQUIRED');
    if (!testkube) return send(res,503,{error:'TESTKUBE_NOT_CONFIGURED'});
    if (testkubeAdmitted >= 2) {
      res.setHeader('retry-after','1');
      return send(res,429,{error:'TESTKUBE_REQUEST_BUSY'});
    }
    testkubeAdmitted++;
    try {
      const body=await readJsonBody(req);
      if(!body||Object.keys(body).length!==1||typeof body.testName!=='string')return send(res,400,{error:'TEST_NAME_REQUIRED'});
      const previous = testkubeSubmissionTail;
      let release;
      testkubeSubmissionTail = new Promise(resolve => { release = resolve; });
      try {
        await previous;
        if (res.destroyed) return;
        return send(res,202,await testkube.submit(body.testName));
      } finally { release(); }
    }catch(e){if(e instanceof AccessError)throw e;return send(res,400,{error:'TESTKUBE_SUBMISSION_UNCONFIRMED'});}
    finally{testkubeAdmitted--;}
  }
  if (req.url === '/runs' && req.method === 'POST') {
    requirePermission(principal,'runs:submit');
    if(isolatedWorkerMode)return send(res,403,{error:'ISOLATED_EXECUTION_JOB_REQUIRED'});
    if(executionApi?.paused)return send(res,503,{error:'EXECUTION_RECONCILIATION_REQUIRED'});
    if (active||executionApi?.busy) return send(res, 429, { error: 'Runner busy; concurrency is limited to one' });
    active = true;
    try {
      const body=await readJsonBody(req);
      if(Object.keys(body).length!==1||typeof body.project!=='string')throw new AccessError(400,'PROJECT_REQUIRED');
      requirePermission(principal,'runs:submit',body.project);
      const profile=trustedProjects.get(body.project);
      if(!principal.local&&(!profile||!process.env.TESTLAB_SNAPSHOT_ROOT))throw new AccessError(403,'IMMUTABLE_EXECUTION_REQUIRED');
      const checkCapacity=async()=>{
       const paths=[workspaceRoot,reportRoot,process.env.TESTLAB_SNAPSHOT_ROOT].filter(Boolean);
       for(const path of paths)if(!(await inspectHostCapacity({path:resolve(path),...(profile?.engine==='qemu-node'?{minFreeMiB:2048,minDiskMiB:3072}:{})})).ready)return false;
       return true;
      };
      const execute=async()=>{
       if(managedGrants){
        if(await mayDispatch(principal,body.project)!==true)throw new AccessError(403,'ACCESS_DENIED');
        if(principal.expiresAt<=Date.now())throw new AccessError(401,'UNAUTHORIZED');
       }
       return profile?.engine==='qemu-node'?executeVmNodeRun({...vmPolicy,workspaceRoot,reportRoot,project:body.project,
       snapshotRoot:process.env.TESTLAB_SNAPSHOT_ROOT,revisionSha256:profile.revisionSha256,checkCapacity})
       :profile?executeImmutableNodeRun({workspaceRoot,reportRoot,project:body.project,
       snapshotRoot:process.env.TESTLAB_SNAPSHOT_ROOT,revisionSha256:profile.revisionSha256,image:profile.image,
       ...(!principal.local?{checkCapacity}:{})})
       :executeRun({workspaceRoot,reportRoot,project:body.project});
      };
      const report=principal.local?await execute():await executeBudgetedRun({tenantId:principal.tenantId,resources,checkCapacity,execute});
      if(principal.local)resources?.bind('run',report.id,principal.tenantId);
      return send(res, 200, report);
    } catch (err) { if(err instanceof AccessError)throw err;return send(res,400,{error:'RUN_REJECTED'}); }
    finally { active = false; }
  }
  const comparison = /^\/runs\/compare\/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/.exec(req.url || '');
  if (comparison && req.method === 'GET') {
    requirePermission(principal,'runs:read');
    if(!owns(principal,'run',comparison[1])||!owns(principal,'run',comparison[2]))return send(res,404,{error:'Not found'});
    let before,after;
    try { [before,after]=await Promise.all([readStoredReport(reportRoot,comparison[1]),readStoredReport(reportRoot,comparison[2])]); }
    catch { return send(res,503,{error:'REPORT_UNAVAILABLE'}); }
    if (!before||!after) return send(res,404,{error:'Not found'});
    try { return send(res,200,compareRunReports(before,after)); }
    catch { return send(res,409,{error:'REPORTS_INCOMPATIBLE'}); }
  }
  const match = /^\/runs\/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/.exec(req.url || '');
  if (match && req.method === 'GET') {
    requirePermission(principal,'runs:read');
    if(!owns(principal,'run',match[1]))return send(res,404,{error:'Not found'});
    try {
      const report = await readStoredReport(reportRoot,match[1]);
      return report ? send(res,200,report) : send(res,404,{error:'Not found'});
    } catch { return send(res,503,{error:'REPORT_UNAVAILABLE'}); }
  }
  return send(res, 404, { error: 'Not found' });
 }catch(e){
  if(e instanceof MobileAdmissionError)return send(res,e.status,{error:e.code});
  if(e instanceof AccessError){
   if(e.code==='REQUEST_LIMIT')res.setHeader('retry-after','60');
   if(e.code==='RUN_BUDGET')res.setHeader('retry-after',String(Math.ceil((86400000-Date.now()%86400000)/1000)));
   return send(res,e.status,{error:e.code});
  }
  return send(res,503,{error:'API_UNAVAILABLE'});
 }finally{admitted--;}
});
server.maxConnections=64;
server.keepAliveTimeout=5000;
if(mobileTransport){
 const address=await mobileTransport.listen(Number(process.env.TESTLAB_RACK_PORT||8788));
 console.log('TestLab mobile rack listening on loopback port '+address.port);
}
server.listen(port, host, () => console.log('TestLab local API listening on http://' + host + ':' + server.address().port));
if(executionApi||mobileTransport){
 executionApi?.wake();
 const timer=executionApi?setInterval(()=>executionApi.wake(),5000):null;
 timer?.unref();
 const drain=listener=>new Promise(resolve=>listener.close(resolve));
 const stop=async()=>{
  if(stopping)return;
  stopping=true;
  clearInterval(timer);
  const tasks=[drain(server),executionApi?.stop()];
  if(mobileTransport)tasks.push(drain(mobileTransport.server));
  const results=await Promise.allSettled(tasks);
  if(results.some(result=>result.status==='rejected'))process.exitCode=1;
  for(const store of [jobs,rack,leases,executionJournal,resources]){
   try{store?.close();}catch{process.exitCode=1;}
  }
 };
 process.once('SIGINT',stop);process.once('SIGTERM',stop);
}
