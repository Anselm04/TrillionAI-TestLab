const variables=['boundA','boundB','boundForeign','lostBinding'];
const not=value=>['not',value];
const and=(...values)=>values.reduce((left,right)=>['and',left,right]);
const or=(...values)=>values.reduce((left,right)=>['or',left,right]);

/** One enrolled immutable receipt, two same-tenant snapshots, and a
 * conflicting tenant scope. Sequential transaction projection only; actual
 * concurrent writer safety is separately tested, not proved by this model. */
export function recoveryReceiptBindingModel(revisionSha256,mutation){
 if(mutation!==undefined&&!['acceptChangedSnapshot','acceptDifferentTenant','forgetOnReopen'].includes(mutation))throw Error('Unknown recovery receipt mutation');
 const empty=and(not('boundA'),not('boundB'),not('boundForeign'));
 const bound=or('boundA','boundB','boundForeign');
 return {version:1,id:'recovery-receipt-binding',revisionSha256,requirements:['FV-03','FV-06','TL-VM-CREDITS'],steps:4,variables:[...variables],
  initial:and(...variables.map(not)),
  invariant:and(not(and('boundA','boundB')),not(and('boundA','boundForeign')),not(and('boundB','boundForeign')),not('lostBinding')),
  actions:[
   {id:'recordA',when:empty,set:{boundA:true}},
   {id:'recordB',when:mutation==='acceptChangedSnapshot'?or(empty,'boundA'):empty,set:{boundB:true}},
   {id:'recordForeign',when:mutation==='acceptDifferentTenant'?or(empty,'boundA'):empty,set:{boundForeign:true}},
   {id:'reopen',when:true,set:mutation==='forgetOnReopen'?{boundA:false,boundB:false,boundForeign:false,lostBinding:or('lostBinding',bound)}:{}},
  ]};
}
