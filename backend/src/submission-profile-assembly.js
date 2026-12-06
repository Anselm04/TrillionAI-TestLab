import {nodeProfileDefinition} from './node-execution-review.js';
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const absolute=p=>typeof p==='string'&&p.startsWith('/')&&!/[\r\n,=\0]/.test(p)&&p.split('/').slice(1).every(x=>x&&x!=='.'&&x!=='..');
// Operator-side assembly only. Provision separately under each service's
// trusted identity; only identical source and execution definitions qualify.
// Guest paths are supplied by protected local configuration, never an upload.
export function assembleSubmissionProfiles({workerApproval,reviewerApproval,workerGuest,reviewerGuest}={}){
 const w=workerApproval,r=reviewerApproval;
 if(!w||!r||typeof w.tenantId!=='string'||!w.tenantId||!uuid.test(w.submissionId??'')||!uuid.test(w.stagedId??'')||
 w.tenantId!==r.tenantId||w.submissionId!==r.submissionId||w.stagedId!==r.stagedId||
 w.profile?.project!==w.stagedId||r.profile?.project!==r.stagedId||
 w.profile?.id!=='submission-'+w.stagedId||r.profile?.id!==w.profile.id)throw Error('Independent provisioning binding mismatch');
 const wd=nodeProfileDefinition(w.profile),rd=nodeProfileDefinition(r.profile);
 if(wd!==rd)throw Error('Independent execution definitions differ');
 function localProfile(p,g){
  if(!absolute(g?.kernel)||!absolute(g?.initrd)||g.kernel===g.initrd)throw Error('Protected guest paths required');
  if(g.kernelSha256!==p.kernelSha256||g.initrdSha256!==p.initrdSha256)throw Error('Guest policy mismatch');
  // Reconstruct the exact allowlist rather than propagate arbitrary options.
  return {id:p.id,project:p.project,revisionSha256:p.revisionSha256,kernelSha256:p.kernelSha256,initrdSha256:p.initrdSha256,acceleration:p.acceleration??'tcg',testTimeoutMs:p.testTimeoutMs??30000,kernel:g.kernel,initrd:g.initrd};
 }
 const workerProfile=localProfile(w.profile,workerGuest),reviewerProfile=localProfile(r.profile,reviewerGuest);
 const approval={tenantId:w.tenantId,submissionId:w.submissionId,stagedId:w.stagedId,profile:{id:w.profile.id,project:w.profile.project,revisionSha256:w.profile.revisionSha256,kernelSha256:w.profile.kernelSha256,initrdSha256:w.profile.initrdSha256,acceleration:w.profile.acceleration??'tcg',testTimeoutMs:w.profile.testTimeoutMs??30000}};
 const controllerProfile={...approval.profile,tenantId:approval.tenantId};
 return {approval,controllerProfile,workerProfile,reviewerProfile,definitionSha256:wd};
}
