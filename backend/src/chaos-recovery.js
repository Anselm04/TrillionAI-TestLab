import {performance} from 'node:perf_hooks';
import {createHash} from 'node:crypto';
const id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const sha=/^[a-f0-9]{64}$/;
const valid=(v,r)=>typeof v==='string'&&r.test(v);
const faults=new Set(['dependency-unavailable','transient-error','restart','latency','snapshot-restore']);
const hash=v=>createHash('sha256').update(JSON.stringify(v)).digest('hex');
// Each enrolled component is checked before, during and after the same fault.
export function normalizeRecoveryContainment(input){
 if(input===undefined)return undefined;
 const {faultTarget,componentIds,mayBeUnavailable}=input??{};
 if(!valid(faultTarget,id)||!Array.isArray(componentIds)||componentIds.length<2||componentIds.length>32||
  !Array.isArray(mayBeUnavailable)||mayBeUnavailable.length>=componentIds.length-1||
  !Array.from(componentIds).every(value=>valid(value,id))||
  new Set(componentIds).size!==componentIds.length||!componentIds.includes(faultTarget)||
  !Array.from(mayBeUnavailable).every(value=>componentIds.includes(value)&&value!==faultTarget)||
  new Set(mayBeUnavailable).size!==mayBeUnavailable.length)throw Error('Invalid recovery containment scope');
 return {faultTarget,componentIds:[...componentIds].sort(),mayBeUnavailable:[...mayBeUnavailable].sort()};
}

function componentStates(input,phase,containment){
 if(!input||typeof input!=='object'||Array.isArray(input)||
  Object.keys(input).length!==containment.componentIds.length)throw Error('Missing recovery component evidence');
 const states=containment.componentIds.map(componentId=>{
  const value=Object.hasOwn(input,componentId)?input[componentId]:null;
  if(phase==='baseline'){
   if(value!=='HEALTHY')throw Error('Unhealthy recovery baseline');
   return [componentId,value];
  }
  if(!['HEALTHY','UNAVAILABLE'].includes(value?.during)||!['HEALTHY','UNAVAILABLE'].includes(value?.after)){
   throw Error('Incomplete recovery component evidence');
  }
  return [componentId,{during:value.during,after:value.after}];
 });
 return Object.fromEntries(states);
}

// Trusted host callbacks must enforce sandbox isolation and hard deadlines.
// No host fault injection, production access or customer remediation.
export async function qualifyRecovery({scope,scenario,adapter,verifyObservation,checkCapacity=async()=>true,signal}={}){
 if(scope?.mode!=='isolated-test'||!valid(scope.environmentId,id)||!valid(scope.revisionSha256,sha)||
 !valid(scenario?.id,id)||!faults.has(scenario.fault)||!Number.isInteger(scenario.maxRecoveryMs)||scenario.maxRecoveryMs<1||scenario.maxRecoveryMs>600000||
 !Number.isInteger(scenario.maxLostRecords)||scenario.maxLostRecords<0||
 adapter?.environmentId!==scope.environmentId||adapter?.revisionSha256!==scope.revisionSha256||
 adapter?.scenarioId!==scenario.id||adapter?.fault!==scenario.fault||
 [adapter?.baseline,adapter?.exercise,adapter?.cleanup,verifyObservation,checkCapacity].some(x=>typeof x!=='function'))throw Error('Invalid recovery qualification');
 const containment=normalizeRecoveryContainment(scenario.containment);
 const context=structuredClone({scope,scenario:{...scenario,...(containment?{containment}:{})}});
 const report=(status,extra={})=>({schemaVersion:1,scenarioId:context.scenario.id,environmentId:context.scope.environmentId,revisionSha256:context.scope.revisionSha256,status,...extra,productionReady:false,deploymentAuthorized:false});
 if(signal?.aborted)return report('INCOMPLETE',{reason:'CANCELLED'});
 let observation,reason,started=false,clean=false;
 try{
 if(await checkCapacity()!==true)return report('INCOMPLETE',{reason:'RESOURCE_LIMIT'});
 if(signal?.aborted)return report('INCOMPLETE',{reason:'CANCELLED'});
 started=Boolean(containment);
 const baseline=structuredClone(await adapter.baseline(structuredClone(context),signal));
 if(!valid(baseline?.stateSha256,sha)||!Number.isSafeInteger(baseline.recordCount)||baseline.recordCount<0)throw Error('Invalid baseline');
 const baselineComponents=containment?componentStates(baseline.components,'baseline',containment):undefined;
 if(signal?.aborted)reason='CANCELLED';
 else if(await checkCapacity()!==true)reason='RESOURCE_LIMIT';
 else if(signal?.aborted)reason='CANCELLED';
 else{
  started=true;
  const start=performance.now();
  const after=await adapter.exercise(structuredClone(context),signal);
  const elapsedMs=Math.ceil(performance.now()-start);
  if(!valid(after?.evidenceId,id)||!valid(after.stateSha256,sha)||!Number.isSafeInteger(after.recordCount)||after.recordCount<0||typeof after.healthy!=='boolean'||!Number.isSafeInteger(after.lostRecords)||after.lostRecords<0||after.lostRecords>baseline.recordCount)throw Error('Invalid recovery evidence');
  const afterComponents=containment?componentStates(after.components,'after',containment):undefined;
  observation={...context,baseline:{stateSha256:baseline.stateSha256,recordCount:baseline.recordCount,
   ...(containment?{components:baselineComponents}:{})},after:{stateSha256:after.stateSha256,recordCount:after.recordCount,
   healthy:after.healthy,lostRecords:after.lostRecords,evidenceId:after.evidenceId,
   ...(containment?{components:afterComponents}:{})},elapsedMs};
 }
 }catch{reason='FIXTURE_ERROR';}
 finally{if(started){try{clean=await adapter.cleanup(structuredClone(context))===true;}catch{clean=false;}}}
 if(started&&!clean)return report('INCOMPLETE',{reason:'SANDBOX_CLEANUP_FAILED'});
 if(signal?.aborted)return report('INCOMPLETE',{reason:'CANCELLED'});
 if(!observation)return report('INCOMPLETE',{reason:reason||'NO_OBSERVATION'});
 try{
 if(await verifyObservation(structuredClone(observation))!==true)return report('INCOMPLETE',{reason:'EVIDENCE_UNVERIFIED'});
 }catch{return report('INCOMPLETE',{reason:'VERIFIER_ERROR'});}
 if(signal?.aborted)return report('INCOMPLETE',{reason:'CANCELLED'});
 const violations=[];
 const checks=[];
 if(containment){
  const {faultTarget,componentIds,mayBeUnavailable}=containment;
  const components=observation.after.components;
  if(components[faultTarget].during!=='UNAVAILABLE')return report('INCOMPLETE',{reason:'DECLARED_FAULT_NOT_OBSERVED'});
  for(const checkId of componentIds){
   const {during,after}=components[checkId];
   const issues=[];
   if(checkId!==faultTarget&&!mayBeUnavailable.includes(checkId)&&during!=='HEALTHY')issues.push({rule:'FAULT_PROPAGATED'});
   if(after!=='HEALTHY')issues.push({rule:'COMPONENT_NOT_RECOVERED'});
   checks.push({checkId,issues});
  }
  for(const rule of ['FAULT_PROPAGATED','COMPONENT_NOT_RECOVERED']){
   if(checks.some(check=>check.issues.some(issue=>issue.rule===rule)))violations.push(rule);
  }
 }
 if(!observation.after.healthy)violations.push('UNHEALTHY');
 if(observation.elapsedMs>context.scenario.maxRecoveryMs)violations.push('RECOVERY_TIME_EXCEEDED');
 if(observation.after.lostRecords>context.scenario.maxLostRecords)violations.push('RECORD_LOSS_EXCEEDED');
 return report(violations.length?'VERIFIED_FAILURE':'DECLARED_RECOVERY_CHECKS_PASSED',{observation,observationSha256:hash(observation),violations,...(containment?{checks}:{})});
}
