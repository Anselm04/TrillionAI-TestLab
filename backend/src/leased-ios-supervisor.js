import {randomUUID} from 'node:crypto';
const serial=/^[A-Za-z0-9][A-Za-z0-9-]{0,127}$/;
const bundle=/^[A-Za-z][A-Za-z0-9-]*(?:\.[A-Za-z0-9-]+)+$/;
const digest=/^[a-f0-9]{64}$/;
// Trusted host adapters must verify the signed artifact and independently
// observe installation state. No customer-supplied shell commands.
export class LeasedIosSupervisor{
 #leases;#approved;#adapter;
 constructor({leases,approvedDevices,adapter,hostPlatform=process.platform}={}){
  if(hostPlatform!=='darwin'||!leases||!Array.isArray(approvedDevices)||!approvedDevices.length||approvedDevices.some(x=>typeof x!=='string'||!serial.test(x))||!['verifyArtifact','isInstalled','install','execute','uninstall'].every(k=>typeof adapter?.[k]==='function'))throw Error('Dedicated macOS host and complete trusted adapter required');
  this.#leases=leases;this.#approved=new Set(approvedDevices);this.#adapter=adapter;
  for(const id of this.#approved)leases.register('ios:'+id);
 }
 async smoke(input){
  const {deviceId,bundleId,artifactPath,artifactSha256,isolationConfirmed,reviewChallengeId,signal}=input??{};
  if(!this.#approved.has(deviceId)||isolationConfirmed!==true||typeof bundleId!=='string'||!bundle.test(bundleId)||typeof artifactPath!=='string'||!digest.test(artifactSha256??''))throw Error('Invalid iOS execution context');
  if(signal?.aborted)return {status:'BLOCKED',reason:'Execution cancelled',leaseReleased:false,productionReady:false,deploymentAuthorized:false};
  const lease=this.#leases.acquire({deviceId:'ios:'+deviceId,runId:randomUUID(),durationMs:300000});
  if(!lease)return {status:'BLOCKED',productionReady:false,deploymentAuthorized:false};
  const execution=new AbortController();
  const stop=()=>execution.abort();
  signal?.addEventListener('abort',stop,{once:true});
  let lost=false;
  const watch=setInterval(()=>{
   if(!this.#leases.heartbeat({...lease,durationMs:300000})){lost=true;execution.abort();}
  },200);
  const context={deviceId,bundleId,artifactPath,artifactSha256,reviewChallengeId};
  let touched=false,cleanupVerified=false,executionResult=null,released=false,failed=false;
  const fenced=()=>execution.signal.aborted||lost;
  const call=async(method,args,{cleanup=false}={})=>{
   if(!cleanup&&fenced())throw Error(lost?'Lease lost':'Device execution cancelled');
   if(!cleanup&&!this.#leases.heartbeat({...lease,durationMs:300000})){lost=true;execution.abort();throw Error('Lease lost');}
   const operation=cleanup?AbortSignal.timeout(15000):execution.signal;
   const result=await this.#adapter[method](args,operation);
   if(cleanup)return result;
   const alive=this.#leases.heartbeat({...lease,durationMs:300000});
   if(fenced()||!alive){
    if(!alive){lost=true;execution.abort();}
    throw Error(lost?'Lease lost during operation':'Late device observation fenced');
   }
   return result;
  };
  try{
   if(await call('verifyArtifact',context)!==true)throw Error('Artifact verification failed');
   if(await call('isInstalled',context)!==false)throw Error('Preexisting application or unknown state');
   touched=true;
   if(await call('install',context)!==true||await call('isInstalled',context)!==true)throw Error('Install not verified');
   executionResult=await call('execute',context);
   if(fenced()||executionResult?.status!=='COMMAND_SUCCEEDED')throw Error(fenced()?'Late device observation fenced':'Execution failed');
  }catch{failed=true;}
  finally{
   clearInterval(watch);
   signal?.removeEventListener('abort',stop);
   if(touched){try{cleanupVerified=await call('uninstall',context,{cleanup:true})===true&&await call('isInstalled',context,{cleanup:true})===false;}catch{cleanupVerified=false;}}
   if(!failed&&!fenced()&&cleanupVerified)released=this.#leases.release({...lease,cleanupVerified:true});
   if(!released)this.#leases.quarantine(lease);
  }
  return {status:released?'SMOKE_OBSERVED':'BLOCKED',deviceId,bundleId,artifactSha256,execution:executionResult,cleanupVerified,leaseReleased:released,observationFenced:fenced(),productionReady:false,deploymentAuthorized:false};
 }
}
