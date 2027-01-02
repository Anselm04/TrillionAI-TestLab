// Finite model: one static and one runtime component in one protected cycle.
// Revocations are allowed after both historical receipts have been collected;
// during-review revocation is covered separately by the real adversarial test.
const vars=['first','second','revokedFirst','revokedSecond','qualified'];
const not=x=>['not',x],and=(...xs)=>xs.reduce((a,b)=>['and',a,b]),implies=(a,b)=>['implies',a,b],eq=(a,b)=>['equals',a,b];
export const mixedRuntimeReviewMutations=Object.freeze(['singleComponentPass','firstRevocationFailOpen','secondRevocationFailOpen']);
export function mixedRuntimeReviewModel(revisionSha256,mutation){
 if(mutation!==undefined&&!mixedRuntimeReviewMutations.includes(mutation))throw Error('Unknown mixed review mutation');
 return {version:1,id:'mixed-runtime-review',revisionSha256,requirements:['FV-03','FV-06','LANG-43'],steps:5,variables:[...vars],
  initial:and(...vars.map(not)),
  invariant:and(implies('second','first'),implies('revokedFirst','second'),implies('revokedSecond','second'),
   eq('qualified',and('first','second',not('revokedFirst'),not('revokedSecond')))),
  actions:[
   {id:'first',when:not('first'),set:{first:true,qualified:mutation==='singleComponentPass'}},
   {id:'second',when:and('first',not('second')),set:{second:true,qualified:true}},
   {id:'revokeFirst',when:'second',set:{revokedFirst:true,qualified:mutation==='firstRevocationFailOpen'?not('revokedSecond'):false}},
   {id:'revokeSecond',when:'second',set:{revokedSecond:true,qualified:mutation==='secondRevocationFailOpen'?not('revokedFirst'):false}},
   {id:'reopen',when:true,set:{}},
  ]};
}
