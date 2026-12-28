import { AndroidWorker } from './android-worker.js';
import { runProcess } from './core.js';
import { randomUUID } from 'node:crypto';

// Trusted single-host supervisor. All workers must use the same protected database.
// No customer-facing arbitrary command interface is exposed.
export class LeasedAndroidSupervisor {
  #leases; #approved; #runner; #evidenceStore; #appiumExecutor;
  constructor({leases,approvedDevices,runner=runProcess,evidenceStore,appiumExecutor}={}){
    if(!leases||!Array.isArray(approvedDevices)||!approvedDevices.length||approvedDevices.some(id=>typeof id!=='string'||!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(id)))throw new Error('Lease store and explicit allowlist required');
    this.#leases=leases;this.#approved=new Set(approvedDevices);this.#runner=runner;this.#evidenceStore=evidenceStore;this.#appiumExecutor=appiumExecutor;
    for(const id of this.#approved)this.#leases.register(id);
  }
  async smoke(input){
    if(!this.#approved.has(input?.deviceId)||input.isolationConfirmed!==true)throw new Error('Unauthorized device or missing isolation');
    if(input.signal?.aborted)return {status:'BLOCKED',reason:'Execution cancelled',leaseReleased:false,productionReady:false,deploymentAuthorized:false};
    const lease=this.#leases.acquire({deviceId:input.deviceId,runId:randomUUID(),durationMs:300000});
    if(!lease)return {status:'BLOCKED',reason:'Device not available',productionReady:false,deploymentAuthorized:false};
    const execution=new AbortController();
    const stop=()=>execution.abort();
    input.signal?.addEventListener('abort',stop,{once:true});
    let lost=false;
    const watch=setInterval(()=>{
      if(!this.#leases.heartbeat({...lease,durationMs:300000})){lost=true;execution.abort();}
    },200);
    const fenced=()=>execution.signal.aborted||lost;
    let report, released=false;
    try{
      const guardedRunner=async(binary,args,options={})=>{
        if(binary==='maestro'&&(args[0]!=='--device'||args[1]!==lease.deviceId||args[2]!=='test'))throw new Error('Maestro command outside lease');
        if(!['apksigner','aapt2','maestro'].includes(binary)&&(binary!=='adb'||args[0]!=='-s'||args[1]!==lease.deviceId))throw new Error('Device command outside lease');
        const cleaning=options.cleanup===true;
        if(!cleaning&&fenced())throw new Error(lost?'Device lease lost':'Device execution cancelled');
        if(!cleaning&&!this.#leases.heartbeat({...lease,durationMs:300000})){lost=true;execution.abort();throw new Error('Device lease lost');}
        const signal=cleaning?AbortSignal.timeout(Math.min(options.timeoutMs??30000,30000)):execution.signal;
        const result=await this.#runner(binary,args,{...options,signal});
        if(cleaning)return result;
        const alive=this.#leases.heartbeat({...lease,durationMs:300000});
        if(fenced()||!alive){
          if(!alive){lost=true;execution.abort();}
          throw new Error(lost?'Device lease lost during command':'Late device observation fenced');
        }
        return result;
      };
      const worker=new AndroidWorker({approvedDevices:[lease.deviceId],runner:guardedRunner,evidenceStore:this.#evidenceStore,appiumExecutor:this.#appiumExecutor});
      report=await worker.smoke({...input,signal:execution.signal});
      // A failed, cancelled, or incomplete run is quarantined even if it never touched hardware.
      if(!fenced()&&report.status==='SMOKE_OBSERVED'&&report.cleanupVerified===true){
        released=this.#leases.release({...lease,cleanupVerified:true});
      }
      if(!released)this.#leases.quarantine(lease);
      return {...report,status:released?report.status:'BLOCKED',leaseReleased:released,observationFenced:fenced(),fence:lease.fence};
    }catch(error){
      this.#leases.quarantine(lease);
      return {status:'BLOCKED',reason:String(error?.message??error),leaseReleased:false,observationFenced:fenced(),productionReady:false,deploymentAuthorized:false};
    }finally{
      clearInterval(watch);
      input.signal?.removeEventListener('abort',stop);
    }
  }
}
