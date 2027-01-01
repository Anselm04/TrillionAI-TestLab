import {runMobileJob} from './mobile-jobs.js';
// The trusted host supplies discovery and profile execution functions. A worker
// may only poll its own platform. Heartbeats continue during test execution and
// abort the operation when the lease is lost. Cleanup stays with the executor.
export async function runMobileWorkerOnce({client,platform,discover,execute,heartbeatIntervalMs=10000}){
 if(!['android','ios'].includes(platform)||typeof discover!=='function'||typeof execute!=='function'||!['heartbeat','poll','complete','claim','finish'].every(k=>typeof client?.[k]==='function')||!Number.isInteger(heartbeatIntervalMs)||heartbeatIntervalMs<10||heartbeatIntervalMs>=30000)throw Error('Invalid worker configuration');
 const beat=async job=>{
  const devices=await discover();
  if(!Array.isArray(devices)||devices.some(d=>d?.platform!==platform))throw Error('Invalid worker inventory');
  if((await client.heartbeat(devices,job)).accepted!==true)throw Error('Heartbeat rejected');
 };
 await beat();
 const {job}=await client.poll(platform);
 if(!job)return {status:'IDLE'};
 const controller=new AbortController();
 let lost=false,pending=null;
 const timer=setInterval(()=>{
  if(!lost&&!pending)pending=beat(job).catch(()=>{lost=true;controller.abort();}).finally(()=>{pending=null;});
 },heartbeatIntervalMs);
 let result;
 try{
  result=await runMobileJob({job,rackClient:client,execute:async context=>{
   if(lost||controller.signal.aborted)throw Error('Worker heartbeat lost');
   const report=await execute(context,controller.signal);
   if(lost||controller.signal.aborted)throw Error('Worker heartbeat lost');
   return report;
  }});
 }catch{result={status:'BLOCKED',rackReleased:false};}
 finally{clearInterval(timer);await pending;}
 if(lost)result={status:'BLOCKED',rackReleased:false};
 const done=await client.complete({...job,result});
 return {status:done.accepted===true?result.status:'BLOCKED',jobId:job.jobId,productionReady:false,deploymentAuthorized:false};
}