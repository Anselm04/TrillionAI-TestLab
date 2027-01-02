// Finite projection of read-only restored execution custody decisions.
// It proves only the declared completed observations; no account deletion
// or settlement capability is created.
const vars=['observed','complete','subjectKnown','deletionAuthorized'];
const not=x=>['not',x],and=(...xs)=>xs.reduce((a,b)=>['and',a,b]),eq=(a,b)=>['equals',a,b],implies=(a,b)=>['implies',a,b];
export const restoredExecutionCustodyCases=Object.freeze(['matched','missingOwner','foreignOwner','foreignReservation','duplicateGrant','unknownState','unscopable']);
export const restoredExecutionCustodyMutations=Object.freeze(['hideMissingOwner','hideUnscopable','authorizeDeletion']);
export function restoredExecutionCustodyModel(revisionSha256,mutation){
 if(mutation!==undefined&&!restoredExecutionCustodyMutations.includes(mutation))throw Error('Unknown retention custody mutation');
 return {version:1,id:'restored-execution-custody',revisionSha256,requirements:['FV-03','FV-06','TL-VM-CREDITS'],steps:3,variables:[...vars],
  initial:and(...vars.map(not)),invariant:and(implies('observed',eq('complete','subjectKnown')),not('deletionAuthorized')),
  actions:restoredExecutionCustodyCases.map(id=>({id,when:true,set:{observed:true,complete:id==='matched',subjectKnown:id==='matched'||(id==='missingOwner'&&mutation==='hideMissingOwner')||(id==='unscopable'&&mutation==='hideUnscopable'),deletionAuthorized:id==='matched'&&mutation==='authorizeDeletion'}}))};
}
