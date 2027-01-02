const vars=['attempted','sensitive','authorized','leak','allowed','publicValue'];
const and=(...xs)=>xs.reduce((a,b)=>['and',a,b]),not=x=>['not',x],eq=(a,b)=>['equals',a,b];
export const privacyBoundaryCases=Object.freeze({
 'sensitive-unapproved':{sensitive:true,authorized:false},
 'sensitive-approved':{sensitive:true,authorized:true},
 'public-unapproved':{sensitive:false,authorized:false},
 'public-approved':{sensitive:false,authorized:true}
});
export const privacyBoundaryMutations=Object.freeze(['hideLeak','ignoreAuthorization','publicAsLeak']);
export function fixedGoPythonPrivacyModel(revisionSha256,mutation){
 if(mutation!==undefined&&!privacyBoundaryMutations.includes(mutation))throw Error('Unknown fixed privacy policy mutation');
 return {version:1,id:'fixed-go-python-privacy-boundary',revisionSha256,requirements:['FV-03','FV-06','LANG-17','LANG-46'],steps:3,variables:[...vars],
 initial:and(...vars.map(not)),
 invariant:and(eq('leak',and('attempted','sensitive',not('authorized'))),eq('allowed',and('attempted','sensitive','authorized')),eq('publicValue',and('attempted',not('sensitive')))),
 actions:Object.entries(privacyBoundaryCases).map(([id,c])=>({id:id.replaceAll('-','_'),when:true,set:{attempted:true,...c,
 leak:(c.sensitive&&!c.authorized&&mutation!=='hideLeak')||(c.sensitive&&c.authorized&&mutation==='ignoreAuthorization')||(!c.sensitive&&mutation==='publicAsLeak'),
 allowed:c.sensitive&&c.authorized&&mutation!=='ignoreAuthorization',publicValue:!c.sensitive&&mutation!=='publicAsLeak'}}))};
}
