import {nodeProfileDefinition} from './node-execution-review.js';
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

// Controller-side gate. resolveApprovedProfile must use a protected registry,
// not customer-provided profile data. This does not provision worker profiles.
export async function resolveSubmissionExecution({admission,tenantId,submissionId,runId,resolveApprovedProfile,signal}){
 if(!uuid.test(submissionId??'')||!uuid.test(runId??'')||typeof resolveApprovedProfile!=='function')throw Error('Invalid submission execution request');
 signal?.throwIfAborted();
 const row=admission.get(tenantId,submissionId);
 if(!row||row.tenantId!==tenantId||row.state!=='STAGED'||!uuid.test(row.stagedId??''))throw Error('Verified submission required');
 const approved=await resolveApprovedProfile({tenantId,submissionId,stagedId:row.stagedId,revisionSha256:row.revisionSha256});
 signal?.throwIfAborted();
 if(!approved||approved.tenantId!==tenantId||approved.submissionId!==submissionId||approved.stagedId!==row.stagedId||approved.profile?.project!==row.stagedId||approved.profile?.revisionSha256!==row.revisionSha256)throw Error('Approved submission worker profile required');
 const current=admission.get(tenantId,submissionId);
 if(!current||current.state!=='STAGED'||current.stagedId!==row.stagedId||current.revisionSha256!==row.revisionSha256)throw Error('Submission changed before execution');
 const profile=structuredClone(approved.profile);
 return {runId,profileId:profile.id,definitionSha256:nodeProfileDefinition(profile),revisionSha256:row.revisionSha256};
}
