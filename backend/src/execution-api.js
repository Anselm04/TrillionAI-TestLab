import {AccessError,requirePermission} from './api-access.js';
// One API coordinator, one durable journal. Reservation/ownership publication
// precedes dispatch; orphaned unowned journal rows are never picked up.
export function createExecutionApi({journal,runtime,resources,profiles,checkCapacity,now=Date.now,schedule=setImmediate}={}){
 if(!journal||!runtime||!resources||!Array.isArray(profiles)||typeof checkCapacity!=='function')throw Error('Durable execution dependencies required');
 const projects=new Map(profiles.map(p=>[p.project,p]));
 if(projects.size!==profiles.length)throw Error('One registered profile per project required');
 let active=false,stopping=false,pending=null;
 journal.recoverInterrupted();
 for(const admission of resources.pendingExecutions()){
  const recovered=journal.get(admission.jobId);
  if(!recovered||!recovered.integrity||recovered.state==='BLOCKED')resources.blockExecution(admission.jobId,{unconfirmed:!recovered||!recovered.integrity||recovered.result?.executionStarted!==false});
 }
 function pump(){
  if(active)return pending;
  if(stopping)return Promise.resolve();active=true;
  pending=(async()=>{
  try{
   for(const admission of resources.pendingExecutions()){
    if(stopping||resources.hasUnconfirmedExecution())break;
    const job=journal.get(admission.jobId);
    if(!job||!job.integrity||job.state==='BLOCKED'||admission.expiresAt<=now()){
     if(job?.state==='QUEUED')journal.cancel(job.runId);
     resources.blockExecution(admission.jobId,{unconfirmed:!job||!job.integrity||job.state==='BLOCKED'&&job.result?.executionStarted!==false});continue;
    }
    if(job.state==='QUEUED'){
     if(await checkCapacity()!==true)break;
     // This authorization deadline bounds queued and running intent. No
     // customer bearer tokens are stored in the journal or worker evidence.
     const controller=new AbortController();const timer=setTimeout(()=>controller.abort(),Math.max(1,admission.expiresAt-now()));
     try{await journal.runNext({expectedRunId:job.runId,checkCapacity:async()=>admission.expiresAt>now()&&await checkCapacity()===true,signal:controller.signal});}finally{clearTimeout(timer);}
    }
    const completed=journal.get(admission.jobId),observation=completed?.result?.observation;
    if(completed?.state!=='VERIFIED'||!completed.integrity||!await runtime.verifyStored(observation,completed)){resources.blockExecution(admission.jobId,{unconfirmed:true});continue;}
    const bundle=await runtime.readBundle(completed.runId);
    // Conservatively cover the signed bundle plus the worker's separate raw
    // report and journal metadata. Reviewer storage has its own hard quota.
    const bytes=2*Buffer.byteLength(JSON.stringify(bundle))+4096;
    resources.completeRun(admission.reservationId,{runId:bundle.report.id,bytes,jobId:completed.runId});
   }
  }finally{active=false;}
  })();return pending;
 }
 function wake(){if(stopping)return;schedule(()=>{if(!stopping)pump().catch(()=>{});});}
 return {
  get busy(){return active;},
  get paused(){return resources.hasUnconfirmedExecution();},
  async submit(principal,project){
   requirePermission(principal,'runs:submit',project);
   const profile=projects.get(project);if(!profile)throw new AccessError(403,'IMMUTABLE_EXECUTION_REQUIRED');
   if(stopping||resources.hasUnconfirmedExecution()||await checkCapacity()!==true)throw new AccessError(503,'EXECUTION_PAUSED');
   const expiresAt=Math.min(now()+240000,principal.expiresAt??Number.MAX_SAFE_INTEGER);
   if(expiresAt<=now()+1000)throw new AccessError(401,'SESSION_EXPIRING');
   const reservationId=resources.reserveRun(principal.tenantId);
   const job=journal.submit({profileId:profile.id,revisionSha256:profile.revisionSha256});
   try{resources.bindExecution({jobId:job.runId,reservationId,tenant:principal.tenantId,expiresAt});}catch(e){journal.cancel(job.runId);throw e;}
   wake();return job;
  },
  async get(principal,jobId){
   requirePermission(principal,'runs:read');
   if(!resources.owns('execution',jobId,principal.tenantId))return null;
   const job=journal.get(jobId),admission=resources.executionJob(jobId);if(!job||!admission)return null;
   const profile=profiles.find(p=>p.id===job.profileId);if(!profile)throw new AccessError(403,'PROFILE_UNAVAILABLE');
   requirePermission(principal,'runs:read',profile.project);
   if(job.state!=='VERIFIED')return job;
   if(admission.state==='PENDING')return {...job,state:'RUNNING',result:null};
   if(admission.state!=='COMPLETE'||!await runtime.verifyStored(job.result?.observation,job))return {...job,state:'BLOCKED',result:null,integrity:false};
   const bundle=await runtime.readBundle(jobId);
   return {...job,report:bundle.report,review:bundle.review,independent:bundle.independent,attestation:bundle.attestation};
  },
  cancel(principal,jobId){
   requirePermission(principal,'runs:submit');
   if(!resources.owns('execution',jobId,principal.tenantId))return null;
   const job=journal.get(jobId),profile=profiles.find(p=>p.id===job?.profileId);
   if(!profile)return null;requirePermission(principal,'runs:submit',profile.project);
   const result=journal.cancel(jobId);
   if(result.status!=='ALREADY_TERMINAL')resources.blockExecution(jobId,{unconfirmed:result.status==='CANCEL_REQUESTED'});
   return result;
  },wake,
  async stop(){stopping=true;for(const job of resources.pendingExecutions())if(journal.get(job.jobId)?.state==='RUNNING')journal.cancel(job.jobId);await pending;},
  pump
 };
}
