// Finite model of the fixed Account decoder. Only known mutations/values
// are admitted; this is not a proof over arbitrary protobuf programs.
const vars=['accepted','complete','ordered','oracleMatches','qualified'];
const and=(...xs)=>xs.reduce((a,b)=>['and',a,b]),implies=(a,b)=>['implies',a,b],eq=(a,b)=>['equals',a,b],not=x=>['not',x];
export const fixedProtobufFlowMutations=Object.freeze(['acceptDuplicate','acceptTruncation','acceptWrongOracle']);
const rejected={accepted:false,complete:false,ordered:false,oracleMatches:false,qualified:false};
const valid={accepted:true,complete:true,ordered:true,oracleMatches:true,qualified:true};
export function fixedProtobufFieldFlowModel(revisionSha256,mutation){
 if(mutation!==undefined&&!fixedProtobufFlowMutations.includes(mutation))throw Error('Unknown field flow mutation');
 return {version:1,id:'fixed-protobuf-field-flow',revisionSha256,requirements:['FV-03','FV-06','LANG-07','LANG-17'],steps:4,variables:[...vars],
  initial:and(...vars.map(not)),
  invariant:and(implies('accepted',and('complete','ordered')),eq('qualified',and('accepted','complete','ordered','oracleMatches'))),
  actions:[
   {id:'valid',when:true,set:{...valid}},
   {id:'alternate',when:true,set:{...valid}},
   {id:'duplicate',when:true,set:{...rejected,accepted:mutation==='acceptDuplicate'}},
   {id:'truncated',when:true,set:{...rejected,accepted:mutation==='acceptTruncation'}},
   {id:'overlong',when:true,set:{...rejected}},
   {id:'unknownField',when:true,set:{...rejected}},
   {id:'wrongOracle',when:true,set:{...valid,oracleMatches:false,qualified:mutation==='acceptWrongOracle'}},
   {id:'reset',when:true,set:{...rejected}},
  ]};
}
