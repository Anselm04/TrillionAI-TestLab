import {createHash} from 'node:crypto';
import {maximumGuestMilliseconds} from './execution-credits.js';
import {AccessError,requirePermission} from './api-access.js';
import {recoverReviewedNodeRun} from './node-review-recovery.js';
// One API coordinator, one durable journal. Reservation/ownership publication
// precedes dispatch; orphaned unowned journal rows are never picked up.
export function createExecutionApi({journal,runtime,resources,profiles,checkCapacity,mayDispatch,creditMode=false,now=Date.now,schedule=setImmediate}={}){
 if(!journal||!runtime||!resources||!Array.isArray(profiles)||typeof checkCapacity!=='function')throw Error('Durable execution dependencies required');
 if(creditMode&&!mayDispatch)throw Error('Execution credits require managed queue authorization');
 // Bind submission profiles to their operator-approved tenant; ordinary legacy profiles retain project grants.
 const projects=new Map(profiles.map(p=>[p.project,structuredClone(p)]));
 const byId=new Map([...projects.values()].map(p=>[p.id,p]));
 if(byId.size!==profiles.length)throw Error('Duplicate execution profile identity');
 for(const p of projects.values())if(p.id.startsWith('submission-')&&(!p.tenantId||p.id!=='submission-'+p.project))throw Error('Tenant-bound submission profile required');
 function authorizeProfile(principal,profile,permission){
  if(profile.id.startsWith('submission-')&&profile.tenantId!==principal.tenantId)throw new AccessError(403,'ACCESS_DENIED');
  requirePermission(principal,permission,profile.project);
 }
 function offer(principal,profile){
  const actual=runtime.profiles?.find(p=>p.id===profile.id);
  if(!actual||typeof actual.execute!=='function'||typeof actual.verify!=='function'||
     !/^[a-f0-9]{64}$/.test(actual.definitionSha256??'')||
     !/^[a-f0-9]{64}$/.test(profile.revisionSha256??''))return null;
  const details={project:profile.project,profileId:profile.id,revisionSha256:profile.revisionSha256,
   definitionSha256:actual.definitionSha256,environmentId:'qemu-node-v1',runStatus:'NOT_EXECUTED',
   memoryMiB:1024,cpus:1,testTimeoutMs:profile.testTimeoutMs??30000,
   maximumCreditHold:creditMode?maximumGuestMilliseconds:0};
  // Concurrency precondition, never a substitute for current access checks.
  const approvalSha256=createHash('sha256').update(JSON.stringify([
   'testlab-reviewed-offer-v1',principal.tenantId,principal.userId,details
  ])).digest('hex');
  return {...details,approvalSha256};
 }
 if(projects.size!==profiles.length)throw Error('One registered profile per project required');
 let active=false,stopping=false,pending=null,recoveryController=null,recoveryCursor=null;
 const mayStart=async()=>!stopping&&await checkCapacity()===true&&!stopping;
 // The durable API intent is committed before touching the journal. This
 // writer transaction can be retried with the same UUID on either side of
 // a journal commit. It may never execute a worker.
 function finishPrepared(jobId,{fresh=false,cancelPrincipal,approved}={}){
  if(stopping)throw new AccessError(503,'EXECUTION_PAUSED');
  let failedInsert=false;
  try{
   return resources.publishPrepared(jobId,scope=>{
    const profile=byId.get(scope.profileId);
    if(!profile||profile.project!==scope.project||profile.revisionSha256!==scope.revisionSha256||
       (profile.id.startsWith('submission-')&&profile.tenantId!==scope.tenant))throw Error('Prepared profile unavailable');
    if(cancelPrincipal)authorizeProfile(cancelPrincipal,profile,'runs:submit');
    if(approved&&(approved.profileId!==scope.profileId||approved.definitionSha256!==scope.definitionSha256||
       approved.revisionSha256!==scope.revisionSha256))throw new AccessError(409,'EXECUTION_APPROVAL_CHANGED');
    const newRow=fresh&&journal.get(jobId)===null;
    let job;
    try{
     job=journal.submit({profileId:scope.profileId,revisionSha256:scope.revisionSha256,
      expectedDefinitionSha256:scope.definitionSha256,preparedRunId:jobId});
    }catch(error){failedInsert=newRow;throw error;}
    if(job.state==='QUEUED'&&(cancelPrincipal||scope.expiresAt<=now())){
     journal.cancel(jobId);
     job=journal.get(jobId);
     if(job?.state!=='BLOCKED')throw Error('Prepared cancellation unavailable');
    }
    return job;
   });
  }catch(error){
   // Never compensate an ambiguous commit, a prior intent or a retry.
   if(failedInsert&&journal.get(jobId)===null)resources.rollbackPrepared(jobId,id=>journal.get(id)===null);
   throw error;
  }
 }
 function recoverPrepared(){
  if(creditMode)for(const {jobId} of resources.preparedExecutions())finishPrepared(jobId);
 }
 const releaseSupervisor=journal.acquireSupervisor();
 try{
  resources.configureExecutionCredits(creditMode);
  journal.recoverInterrupted();
  recoverPrepared();
  for(const admission of resources.pendingExecutions()){
   const recovered=journal.get(admission.jobId);
   if(!recovered||!recovered.integrity||recovered.state==='BLOCKED')resources.blockExecution(admission.jobId,{unconfirmed:!recovered||!recovered.integrity||recovered.result?.executionStarted!==false});
  }
 }catch(error){releaseSupervisor();throw error;}
 function account(admission,completed,bundle,{recovered=false}={}){
  // The signed bundle, raw worker report and journal metadata are charged
  // against the existing storage reservation.
  const bytes=2*Buffer.byteLength(JSON.stringify(bundle))+4096;
  resources.completeRun(admission.reservationId,{runId:bundle.report.id,bytes,jobId:completed.runId,recovered,
   ...(creditMode?{consumed:bundle.report.execution?.guestMilliseconds}:{})});
 }
 async function reconcile(){
  const admission=resources.nextReconciliation(recoveryCursor);
  if(!admission||typeof runtime.recover!=='function')return;
  if(!await mayStart())return;
  // Spend at most one recovery budget per pump. An unverified job retains
  // its hold while later jobs can be considered on subsequent pumps.
  recoveryCursor=admission;
  let job=journal.get(admission.jobId);
  if(!job?.integrity)return;
  const controller=new AbortController();
  recoveryController=controller;
  const signal=AbortSignal.any([controller.signal,AbortSignal.timeout(240000)]);
  try {
   let bundle;
   if(job.state==='VERIFIED'){
    bundle=await runtime.readBundle(job.runId).catch(()=>null);
   }else if(job.state==='BLOCKED'&&['INTERRUPTED_EXECUTION_REQUIRES_REVIEW','EXECUTION_OR_VERIFICATION_FAILED','CANCEL_REQUESTED'].includes(job.result?.reason)){
    const restored=await recoverReviewedNodeRun({job,journal,runtime,signal});
    if(!restored)return;
    bundle=restored.bundle;
    job=restored.job;
   }
   if(job?.state!=='VERIFIED'||!bundle||signal.aborted||
      await runtime.verifyStored(job.result?.observation??job.result?.settlementReceipt,job,bundle)!==true||signal.aborted)return;
   account(admission,job,bundle,{recovered:true});
  }finally{recoveryController=null;}
 }
 function pump(){
  if(active)return pending;
  if(stopping)return Promise.resolve();active=true;
  pending=(async()=>{
  try{
   recoverPrepared();
   if(resources.hasUnconfirmedExecution()){
    await reconcile();
    if(resources.hasUnconfirmedExecution()||stopping)return;
   }
   for(const admission of resources.pendingExecutions()){
    if(stopping||resources.hasUnconfirmedExecution())break;
    const job=journal.get(admission.jobId);
    if(!job||!job.integrity||job.state==='BLOCKED'||(job.state==='QUEUED'&&admission.expiresAt<=now())){
     if(job?.state==='QUEUED')journal.cancel(job.runId);
     resources.blockExecution(admission.jobId,{unconfirmed:!job||!job.integrity||job.state==='BLOCKED'&&job.result?.executionStarted!==false});continue;
    }
    if(job.state==='QUEUED'){
     if(!await mayStart())break;
     // This authorization deadline bounds queued and running intent. No
     // customer bearer tokens are stored in the journal or worker evidence.
     const controller=new AbortController();const timer=setTimeout(()=>controller.abort(),Math.max(1,admission.expiresAt-now()));
     let denied=false;
     let outcome;
     try {
      outcome=await journal.runNext({expectedRunId:job.runId,signal:controller.signal,async checkCapacity(){
       if (!await mayStart()) return false;
       const project=byId.get(job.profileId)?.project;
       const authority=resources.executionAuthority(job.runId);
       if (mayDispatch && (!project || !authority || await mayDispatch(authority,project)!==true ||
           (creditMode&&!resources.hasExecutionEntitlement(authority.tenantId,now(),
             {jobId:job.runId,project,revision:job.revisionSha256})))) {
        denied=true;
        return false;
       }
       return !stopping&&admission.expiresAt>now();
      }});
     } finally {clearTimeout(timer);}
     if ((denied || admission.expiresAt<=now()) && journal.get(job.runId)?.state==='QUEUED') {
      journal.cancel(job.runId);
      resources.blockExecution(job.runId);
      continue;
     }
     if (['PAUSED','IDLE_OR_BUSY'].includes(outcome?.status)) break;
    }
    const completed=journal.get(admission.jobId),observation=completed?.result?.observation;
    if(completed?.state!=='VERIFIED'||!completed.integrity){resources.blockExecution(admission.jobId,{unconfirmed:true});continue;}
    const bundle=await runtime.readBundle(completed.runId).catch(()=>null);
    if(!bundle||await runtime.verifyStored(observation,completed,bundle)!==true){resources.blockExecution(admission.jobId,{unconfirmed:true});continue;}
    try{
     account(admission,completed,bundle);
    }catch(error){
     if(!creditMode)throw error;
     resources.blockExecution(completed.runId,{unconfirmed:true});
    }
   }
  }finally{active=false;}
  })();return pending;
 }
 function wake(){if(stopping)return;schedule(()=>{if(!stopping)pump().catch(()=>{});});}
 return {
  get busy(){return active;},
  get paused(){return resources.hasUnconfirmedExecution();},
  // Report only actual registered runtime profiles visible to this principal.
  // Enrollment is not a run, an entitlement, or a promise of available capacity.
  catalog(principal){
   requirePermission(principal,'runs:read');
   const visible=[];
   for(const profile of projects.values()){
    try{authorizeProfile(principal,profile,'runs:read');}
    catch(error){if(error instanceof AccessError&&error.status===403)continue;throw error;}
    const entry=offer(principal,profile);
    if(entry)visible.push(entry);
   }
   return {schemaVersion:1,scope:'REGISTERED_REVIEWED_NODE_PROFILES',
    profiles:visible.sort((a,b)=>a.project.localeCompare(b.project)),
    productionReady:false,deploymentAuthorized:false};
  },
  recent(principal){
   requirePermission(principal,'runs:read');
   const jobs=[];
   for(const runId of resources.recentExecutionIds(principal.tenantId)){
    const entry=journal.reference(runId);
    const profile=byId.get(entry?.profileId);
    if(!profile||entry.runId!==runId)continue;
    try{authorizeProfile(principal,profile,'runs:read');}
    catch(error){if(error instanceof AccessError&&error.status===403)continue;throw error;}
    const {profileId,definitionSha256,revisionSha256}=entry;
    jobs.push({runId,project:profile.project,profileId,definitionSha256,revisionSha256});
   }
   return {schemaVersion:1,scope:'RECENT_EXECUTION_REFERENCES',jobs,
    productionReady:false,deploymentAuthorized:false};
  },
  async submit(principal,project,requestId,approvalSha256){
   requirePermission(principal,'runs:submit',project);
   const profile=projects.get(project);if(!profile)throw new AccessError(403,'IMMUTABLE_EXECUTION_REQUIRED');
   authorizeProfile(principal,profile,'runs:submit');
   let approved;
   if(approvalSha256!==undefined){
    authorizeProfile(principal,profile,'runs:read');
    approved=offer(principal,profile);
    if(!approved||approvalSha256!==approved.approvalSha256)throw new AccessError(409,'EXECUTION_APPROVAL_CHANGED');
   }
   const authority=mayDispatch?{userId:principal.userId,tenantId:principal.tenantId,aal2:principal.aal2,sessionSha256:principal.sessionSha256}:undefined;
   if(mayDispatch && await mayDispatch(authority,project)!==true)throw new AccessError(403,'ACCESS_DENIED');
   const credit=creditMode?{requestId,project,revision:profile.revisionSha256}:undefined;
   if(credit){
    const prior=resources.findCreditExecution(principal.tenantId,credit);
    if(prior)return submitted(prior,approved);
   }
   if(resources.hasUnconfirmedExecution()||!await mayStart()||resources.hasUnconfirmedExecution())throw new AccessError(503,'EXECUTION_PAUSED');
   const expiresAt=Math.min(now()+240000,principal.expiresAt??Number.MAX_SAFE_INTEGER);
   if(expiresAt<=now()+1000)throw new AccessError(401,'SESSION_EXPIRING');
   if(credit){
    const preparation=journal.prepareSubmission({profileId:profile.id,revisionSha256:profile.revisionSha256,
     expectedDefinitionSha256:approved?.definitionSha256});
    const jobId=resources.bindExecution({jobId:preparation.runId,tenant:principal.tenantId,
     expiresAt,authority,credit,preparation});
    // A concurrent request may have committed while capacity was checked.
    if(jobId!==preparation.runId)return submitted(jobId,approved);
    const job=finishPrepared(jobId,{fresh:true});
    wake();return job;
   }
   let job;
   const createJobId=()=>{
    job=journal.submit({profileId:profile.id,expectedDefinitionSha256:approved?.definitionSha256,revisionSha256:profile.revisionSha256});
    return job.runId;
   };
   try{
    const bound=resources.bindExecution({tenant:principal.tenantId,expiresAt,authority,createJobId});
    if(bound!==job.runId)throw Error('Execution admission identity mismatch');
   }catch(e){if(job)journal.cancel(job.runId);throw e;}
   wake();return job;
  },
  async get(principal,jobId){
   requirePermission(principal,'runs:read');
   if(!resources.owns('execution',jobId,principal.tenantId))return null;
   const admission=resources.executionJob(jobId);
   if(admission?.state==='PREPARED')throw new AccessError(503,'EXECUTION_RECONCILIATION_REQUIRED');
   const job=journal.get(jobId);if(!job||!admission)return null;
   const profile=byId.get(job.profileId);if(!profile)throw new AccessError(403,'PROFILE_UNAVAILABLE');
   authorizeProfile(principal,profile,'runs:read');
   if(job.state!=='VERIFIED')return job;
   if(admission.state==='PENDING')return {...job,state:'RUNNING',result:null};
   const bundle=admission.state==='COMPLETE'&&await runtime.readBundle(jobId).catch(()=>null);
   if(!bundle||await runtime.verifyStored(job.result?.observation??job.result?.settlementReceipt,job,bundle)!==true)return {...job,state:'BLOCKED',result:null,integrity:false};
   if(job.result?.settlementReceipt)return {...job,state:'BLOCKED',result:{reason:'CANCELLED_RECEIPT_RECONCILED'}};
   return {...job,report:bundle.report,review:bundle.review,independent:bundle.independent,attestation:bundle.attestation};
  },
  cancel(principal,jobId){
   requirePermission(principal,'runs:submit');
   if(!resources.owns('execution',jobId,principal.tenantId))return null;
   if(creditMode&&resources.executionJob(jobId)?.state==='PREPARED'){
    const cancelled=finishPrepared(jobId,{cancelPrincipal:principal});
    return {status:cancelled.result.reason,runId:jobId};
   }
   const job=journal.get(jobId),profile=byId.get(job?.profileId);
   if(!profile)return null;authorizeProfile(principal,profile,'runs:submit');
   if(stopping)throw new AccessError(503,'EXECUTION_PAUSED');
   const result=journal.cancel(jobId);
   if(result.status!=='ALREADY_TERMINAL')resources.blockExecution(jobId,{unconfirmed:result.status==='CANCEL_REQUESTED'});
   return result;
  },wake,
  async stop(){
   if(!stopping){
    stopping=true;
    recoveryController?.abort();
    for(const job of resources.pendingExecutions())if(journal.get(job.jobId)?.state==='RUNNING')journal.cancel(job.jobId);
   }
   try{await pending;}finally{releaseSupervisor();}
  },
  pump
 };
 function submitted(jobId,approved){
  if(resources.executionJob(jobId)?.state==='PREPARED'){
   finishPrepared(jobId,{approved});
   wake();
  }
  const job=journal.get(jobId);
  if(!job?.integrity)throw new AccessError(503,'EXECUTION_RECONCILIATION_REQUIRED');
  if(approved&&(job.profileId!==approved.profileId||job.definitionSha256!==approved.definitionSha256||
     job.revisionSha256!==approved.revisionSha256))throw new AccessError(409,'EXECUTION_APPROVAL_CHANGED');
  return {...job,state:job.state==='VERIFIED'?'RUNNING':job.state,result:null};
 }
}
