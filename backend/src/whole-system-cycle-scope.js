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

// A formal receipt is enrolled for the exact runtime plan/scope/cycle, not
// just the source revision. The binding is portable to the independent role.
export function wholeSystemFormalCycleSha256({cycleId,planSha256,scopeContextSha256}){
 if(typeof cycleId!=='string'||!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(cycleId)||
    ![planSha256,scopeContextSha256].every(value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value)))
  throw Error('Invalid whole-system formal cycle');
 return digest({version:1,cycleId,planSha256,scopeContextSha256});
}
