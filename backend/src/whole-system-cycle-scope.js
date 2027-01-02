import {createHash} from 'node:crypto';

// Preserve the existing durable cycle identities. Dispatch and read-only
// retest derive the same binding from independently enrolled inputs.
const digest=value=>createHash('sha256').update(JSON.stringify(value)).digest('hex');

export function wholeSystemScopeContextSha256({projectScope,properties,componentByTest,formalByProperty}){
 return digest({
  ...(projectScope ? {projectScope} : {}),
  properties:properties.map(property=>({
   id:property.id,assumptions:property.assumptions,components:property.components.map(link=>link.id),
   formalComponents:formalByProperty.get(property.id),
  })),
  componentByTest:[...componentByTest].sort(),
 });
}

export function journalPlanScopeDigest(planSha256,profiles,scopeContextSha256){
 return digest({
  plan:planSha256,profiles:[...profiles].sort(),
  ...(scopeContextSha256===undefined?{}:{context:scopeContextSha256}),
 });
}
