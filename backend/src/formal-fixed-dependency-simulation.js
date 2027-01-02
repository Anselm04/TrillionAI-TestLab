// Finite stateless response-policy model. Each action makes exactly one
// new fixed disposable loopback request; transport/property semantics
// outside these specific controls are not modeled.
const vars=['attempted','accepted','valid','current','bounded','oneRequest','followedRedirect'];
const and=(...xs)=>xs.reduce((a,b)=>['and',a,b]),implies=(a,b)=>['implies',a,b],not=x=>['not',x],eq=(a,b)=>['equals',a,b];
export const fixedDependencyMutations=Object.freeze(['acceptStale','retryAfterFailure','followRedirect','acceptOversize']);
export const fixedDependencyCases=Object.freeze({
 success:{valid:true,current:true,bounded:true},malformed:{valid:false,current:false,bounded:true},wrongType:{valid:false,current:false,bounded:true},stale:{valid:true,current:false,bounded:true},
 unavailable:{valid:false,current:false,bounded:true},redirect:{valid:false,current:false,bounded:true},oversize:{valid:false,current:false,bounded:false},timeout:{valid:false,current:false,bounded:true},
});
export function fixedDependencySimulationModel(revisionSha256,mutation){
 if(mutation!==undefined&&!fixedDependencyMutations.includes(mutation))throw Error('Unknown fixed dependency mutation');
 return {version:1,id:'fixed-local-dependency-response-policy',revisionSha256,requirements:['FV-03','FV-06','LANG-17','LANG-40'],steps:4,variables:[...vars],
  initial:and(...vars.map(not)),
  invariant:and(implies('attempted',and('oneRequest',not('followedRedirect'))),eq('accepted',and('attempted','valid','current','bounded'))),
  actions:Object.entries(fixedDependencyCases).map(([id,condition])=>({id,when:true,set:{attempted:true,accepted:id==='success'||(id==='stale'&&mutation==='acceptStale')||(id==='oversize'&&mutation==='acceptOversize'),...condition,
   oneRequest:!(id==='unavailable'&&mutation==='retryAfterFailure'),followedRedirect:id==='redirect'&&mutation==='followRedirect'}}))};
}
