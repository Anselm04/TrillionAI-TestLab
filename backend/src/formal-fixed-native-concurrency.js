// Finite completed-outcome projection only, not a proof of arbitrary
// thread interleavings, scheduler progress, memory ordering or race freedom.
const vars=['attempted','guarded','bothCompleted','finalTwo','lostUpdate'];
const and=(...xs)=>xs.reduce((a,b)=>['and',a,b]),not=x=>['not',x],eq=(a,b)=>['equals',a,b],implies=(a,b)=>['implies',a,b];
export const nativeConcurrencyMutations=Object.freeze(['guardLost','hideLost','incomplete']);
export function fixedNativeConcurrencyModel(revisionSha256,mutation){
 if(mutation!==undefined&&!nativeConcurrencyMutations.includes(mutation))throw Error('Unknown fixed concurrency mutation');
 return {version:1,id:'fixed-native-concurrency-outcomes',revisionSha256,requirements:['FV-03','FV-06','LANG-11','LANG-16','LANG-17'],steps:3,variables:[...vars],
  initial:and(...vars.map(not)),
  invariant:and(implies('attempted','bothCompleted'),eq('finalTwo',and('attempted','guarded')),eq('lostUpdate',and('attempted',not('guarded')))),
  actions:[
   {id:'atomic',when:true,set:{attempted:true,guarded:true,bothCompleted:true,finalTwo:mutation!=='guardLost',lostUpdate:mutation==='guardLost'}},
   {id:'read_modify_write',when:true,set:{attempted:true,guarded:false,bothCompleted:mutation!=='incomplete',finalTwo:false,lostUpdate:mutation!=='hideLost'}}
  ]};
}
