// Finite model of one fixed native semantic adapter, initial enrollment,
// revocation and one genuinely changed replacement artifact.
const variables=['enrolled','revoked','replacement','oldMatched','replacementMatched'];
const not=x=>['not',x],and=(...xs)=>xs.reduce((a,b)=>['and',a,b]);
const implies=(a,b)=>['implies',a,b],equals=(a,b)=>['equals',a,b];
export const semanticGovernanceMutations=Object.freeze(['revocationFailOpen','revokedResurrection','unsignedEnrollment']);
export function semanticGovernanceModel(revisionSha256,mutation){
 if(mutation!==undefined&&!semanticGovernanceMutations.includes(mutation))throw Error('Unknown semantic governance mutation');
 const activeOld=and('enrolled',not('revoked')),unreplaced=and('revoked',not('replacement'));
 return {version:1,id:'semantic-adapter-governance',revisionSha256,requirements:['FV-03','FV-06','LANG-43'],steps:5,variables:[...variables],
  initial:and(...variables.map(not)),
  invariant:and(implies('revoked','enrolled'),implies('replacement','revoked'),
   equals('oldMatched',activeOld),equals('replacementMatched','replacement')),
  actions:[
   // Repeat exact enrollment/revocation/replacement is idempotent.
   {id:'enroll',when:not('revoked'),set:{enrolled:true,oldMatched:true}},
   {id:'revoke',when:and('enrolled',not('replacement')),set:{revoked:true,oldMatched:mutation==='revocationFailOpen'}},
   {id:'replace',when:'revoked',set:{replacement:true,replacementMatched:true,oldMatched:false}},
   {id:'resurrect',when:mutation==='revokedResurrection'?unreplaced:false,set:{oldMatched:true}},
   {id:'untrusted',when:mutation==='unsignedEnrollment'?not('enrolled'):false,set:{oldMatched:true}},
   {id:'conflict',when:false,set:{}},
   {id:'reopen',when:true,set:{}},
  ],
 };
}

// One enrolled project-scoped native fixture, one durable run and an
// independent reviewer. Revocation retires current evidence even when
// the historical signed result remains intact.
const runVariables=['revoked','queued','verified','blocked','current','badAccepted'];
const or=(...xs)=>xs.reduce((a,b)=>['or',a,b]);
export const semanticReviewMutations=Object.freeze(['forgedReceiptAccepted','revokedEvidenceCurrent','crossRunReceiptAccepted']);
export function semanticReviewModel(revisionSha256,mutation){
 if(mutation!==undefined&&!semanticReviewMutations.includes(mutation))throw Error('Unknown semantic review mutation');
 const noJob=not(or('queued','verified','blocked'));
 const wrong=(name)=>({queued:false,verified:mutation===name,blocked:mutation!==name,
  current:mutation===name?not('revoked'):false,badAccepted:mutation===name});
 return {version:1,id:'semantic-independent-review',revisionSha256,requirements:['FV-03','FV-06','LANG-43'],steps:5,variables:[...runVariables],
  initial:and(...runVariables.map(not)),
  invariant:and(not(and('queued',or('verified','blocked'))),not(and('verified','blocked')),
   equals('current',and('verified',not('revoked'))),not('badAccepted')),
  actions:[
   {id:'queue',when:noJob,set:{queued:true}},
   {id:'goodReview',when:'queued',set:{queued:false,verified:not('revoked'),blocked:'revoked',current:not('revoked')}},
   {id:'forgedReview',when:'queued',set:wrong('forgedReceiptAccepted')},
   {id:'crossRunReview',when:'queued',set:wrong('crossRunReceiptAccepted')},
   {id:'revoke',when:true,set:{revoked:true,current:mutation==='revokedEvidenceCurrent'?'verified':false}},
   {id:'reopen',when:true,set:{}},
  ],
 };
}
