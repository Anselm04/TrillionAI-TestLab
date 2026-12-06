import {stageSubmission} from './submission-staging.js';

// Trusted coordinator boundary. Tenant identity must come from authenticated context.
export async function admitAndStageSubmission({admission,root,tenantId,entries,readChunks,signal,checkCapacity}){
 if(typeof readChunks!=='function')throw Error('Submission reader required');
 signal?.throwIfAborted();
 // Copy validated input before any asynchronous operation.
 const snapshot=structuredClone(entries);
 const reservation=admission.reserve({tenantId,entries:snapshot});
 try{
  const result=await stageSubmission({root,tenantId,entries:snapshot,readChunks,signal,checkCapacity});
  return admission.complete(tenantId,reservation.id,result);
 }catch(error){
  // Never release a reservation when publication or cleanup may be uncertain.
  admission.markUncertain(tenantId,reservation.id);
  throw error;
 }
}
