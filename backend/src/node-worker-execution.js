import {attestNodeReport,nodeProfileDefinition} from './node-execution-review.js';
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
export function createNodeWorkerExecution({profiles,workerPrivateKey,execute,requireExecutionContext=false}={}){
 if(!Array.isArray(profiles)||!profiles.length||profiles.length>500||workerPrivateKey?.type!=='private'||workerPrivateKey.asymmetricKeyType!=='ed25519'||typeof execute!=='function')throw Error('Protected worker configuration required');
 const registered=new Map();
 for(const input of profiles){
  const p=structuredClone(input),definitionSha256=nodeProfileDefinition(p);
  if(registered.has(p.id))throw Error('Duplicate worker profile');
  registered.set(p.id,{p,definitionSha256});
 }
 let active=false;
 return async(expected,signal)=>{
  if(!expected||Object.keys(expected).sort().join(',')!=='definitionSha256,profileId,revisionSha256,runId')throw Error('Invalid worker context');
  const entry=registered.get(expected.profileId);
  if(!entry||!uuid.test(expected.runId)||expected.definitionSha256!==entry.definitionSha256||expected.revisionSha256!==entry.p.revisionSha256||signal?.aborted)throw Error('Unapproved worker context');
  if(active)throw Error('Worker busy');
  active=true;
  try{
   const context=structuredClone(expected);
   const report=await execute({...structuredClone(entry.p),executionContext:structuredClone(context)},signal);
   if(signal?.aborted)throw Error('Worker interrupted');
   return {report,attestation:attestNodeReport({report,expected:context,profile:entry.p,workerPrivateKey,requireExecutionContext})};
  }finally{active=false;}
 };
}
