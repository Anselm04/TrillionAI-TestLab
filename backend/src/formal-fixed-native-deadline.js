// Completed virtual-time deadline outcomes, not wall-clock scheduling,
// physical AArch64 execution or hard real-time proof.
const vars=['attempted','withinDeadline','allCompleted','missed'];
const and=(...xs)=>xs.reduce((a,b)=>['and',a,b]),not=x=>['not',x],eq=(a,b)=>['equals',a,b],implies=(a,b)=>['implies',a,b];
export const nativeDeadlineMutations=Object.freeze(['hideDelayedMiss','falseBaselineMiss','incomplete']);
export function fixedNativeDeadlineModel(revisionSha256,mutation){
 if(mutation!==undefined&&!nativeDeadlineMutations.includes(mutation))throw Error('Unknown finite deadline mutation');
 return {version:1,id:'fixed-native-virtual-deadline-outcomes',revisionSha256,requirements:['FV-03','FV-06','LANG-17','LANG-37'],steps:3,variables:[...vars],
  initial:and(...vars.map(not)),
  invariant:and(implies('attempted','allCompleted'),eq('missed',and('attempted',not('withinDeadline')))),
  actions:[
   {id:'baseline',when:true,set:{attempted:true,withinDeadline:true,allCompleted:true,missed:mutation==='falseBaselineMiss'}},
   {id:'delayed',when:true,set:{attempted:true,withinDeadline:false,allCompleted:mutation!=='incomplete',missed:mutation!=='hideDelayedMiss'}}
  ]};
}
