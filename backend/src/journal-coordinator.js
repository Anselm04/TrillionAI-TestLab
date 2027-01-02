import {journalPlanScopeDigest} from './whole-system-cycle-scope.js';
import {createTraceabilityPlan} from './requirement-traceability.js';
import {coordinateSeniorTests} from './senior-test-coordinator.js';
import {recoverReviewedNodeRun} from './node-review-recovery.js';
const id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

// The journal and registry are trusted local supervisor dependencies.
// Each registered profile must independently verify its execution evidence.
// This bridge does not accept executable commands from submitted plans.
export async function coordinateJournalTests({plan,journal,bindings,verifyObservation,checkCapacity,signal,maxTests=30,cycleId,scopeContextSha256,nodeRuntime,priorityTestIds}={}){
 const canonical=createTraceabilityPlan(plan);
 if(canonical.planSha256!==plan.planSha256||!Array.isArray(bindings)||bindings.length>500||
 typeof verifyObservation!=='function'||typeof checkCapacity!=='function'||
 (scopeContextSha256!==undefined&&(typeof scopeContextSha256!=='string'||!(/^[a-f0-9]{64}$/).test(scopeContextSha256)))||
 (nodeRuntime!==undefined&&(cycleId===undefined||typeof nodeRuntime?.recover!=='function'||
   typeof nodeRuntime.verifyStored!=='function'||typeof journal?.confirmRecovered!=='function'))||
 (cycleId!==undefined&&(typeof cycleId!=='string'||!id.test(cycleId)||!['findPlanRun','verifyStoredObservation'].every(k=>typeof journal?.[k]==='function')))||
 !['submit','get','runNext'].every(k=>typeof journal?.[k]==='function'))throw Error('Invalid journal coordinator configuration');
 const profiles=new Map();
 for(const b of bindings){
  const t=canonical.tests.find(x=>x.id===b?.testId);
  if(!t||profiles.has(t.id)||typeof b.profileId!=='string'||!id.test(b.profileId)||b.definitionSha256!==t.definitionSha256||b.environmentId!==t.environmentId)throw Error('Invalid profile binding');
  profiles.set(t.id,b.profileId);
 }
 if(priorityTestIds!==undefined&&(!Array.isArray(priorityTestIds)||priorityTestIds.length!==canonical.tests.length||
   new Set(priorityTestIds).size!==priorityTestIds.length||!priorityTestIds.every(id=>canonical.tests.some(test=>test.id===id))))
   throw Error('Invalid registered test priority');
 const revisionSha256=canonical.revisionSha256;
 const scopeDigest=journalPlanScopeDigest(canonical.planSha256,profiles,scopeContextSha256);
 const resumedRuns=new Set();
 const available=async()=>!signal?.aborted&&await checkCapacity()===true&&!signal?.aborted;
 let recoveryAttempts=0;
 const adapters=canonical.tests.filter(t=>profiles.has(t.id)).map(t=>{
  const profileId=profiles.get(t.id);
  const planCycle=cycleId===undefined?undefined:{cycleId,scopeDigest,testId:t.id};
  function verified(job){
   const o=job?.result?.observation;
   if(job?.state!=='VERIFIED'||job.integrity!==true||job.profileId!==profileId||
      job.revisionSha256!==revisionSha256||job.definitionSha256!==t.definitionSha256||
      o?.runId!==job.runId||o.testId!==t.id||o.environmentId!==t.environmentId)throw Error('Journal evidence mismatch');
   return o;
  }
  return {testId:t.id,definitionSha256:t.definitionSha256,environmentId:t.environmentId,
   resume:planCycle?async()=>{
    if(signal?.aborted)return undefined;
    const job=journal.findPlanRun(planCycle);
    if(!job||job.state==='QUEUED'||job.state==='RUNNING')return undefined;
    if(nodeRuntime&&job.state==='BLOCKED'&&job.integrity===true&&job.profileId===profileId&&
       job.definitionSha256===t.definitionSha256&&job.revisionSha256===revisionSha256&&
       ['INTERRUPTED_EXECUTION_REQUIRES_REVIEW','EXECUTION_OR_VERIFICATION_FAILED'].includes(job.result?.reason)&&
       recoveryAttempts<maxTests&&await available()){
     recoveryAttempts++;
     const restored=await recoverReviewedNodeRun({job,journal,runtime:nodeRuntime,signal});
     if(restored)return verified(restored.job);
    }
    const observation=verified(job);
    resumedRuns.add(job.runId);
    return observation;
   }:undefined,
   async execute(){
    if(signal?.aborted)throw Error('Cancelled');
    const job=journal.submit({profileId,revisionSha256,expectedDefinitionSha256:t.definitionSha256,
     ...(planCycle?{planCycle}:{})});
    if(job.definitionSha256!==t.definitionSha256)throw Error('Profile definition mismatch');
    if(job.state==='QUEUED'){
     const result=await journal.runNext({checkCapacity,signal,expectedRunId:job.runId});
     if(result?.state!=='VERIFIED')resumedRuns.add(job.runId);
    }else resumedRuns.add(job.runId);
    if(signal?.aborted)throw Error('Cancelled');
    return verified(journal.get(job.runId));
   }
  };
 });
 return coordinateSeniorTests({plan:canonical,adapters,checkCapacity:available,maxTests,
  ...(priorityTestIds===undefined?{}:{proposeOrder:()=>[...priorityTestIds]}),
  verifyObservation:async (observation,...args)=>{
   if(signal?.aborted||(cycleId!==undefined&&!await available()))return false;
   // Signed static-native manifests can be revoked while a later component
   // runs. Recheck these even when fresh; keep existing runtime review
   // semantics (and avoid duplicate reviewer executions) for other profiles.
   if(cycleId!==undefined&&(resumedRuns.has(observation.runId)||
      ['STATIC_NATIVE_SEMANTIC_FIXTURE','TRUSTED_NATIVE_ABI_RESOURCE_FIXTURE','TRUSTED_NATIVE_WIRE_FIXTURE','TRUSTED_WASM_HOST_FIXTURE','TRUSTED_LOCAL_DEPENDENCY_FIXTURE','TRUSTED_CROSS_LANGUAGE_FLOW_FIXTURE','TRUSTED_NATIVE_NUMERICAL_FIXTURE','TRUSTED_NATIVE_TRANSLATION_FIXTURE','TRUSTED_GENERATED_TYPESCRIPT_FIXTURE','TRUSTED_NATIVE_MACRO_FIXTURE','TRUSTED_HDL_TIMING_TRACE_FIXTURE','TRUSTED_V8_JIT_FIXTURE','TRUSTED_JAVA_JIT_FIXTURE','TRUSTED_NATIVE_DEADLINE_TRACE_FIXTURE','TRUSTED_NATIVE_RUNTIME_PROTOCOL_FIXTURE','TRUSTED_NATIVE_CONCURRENCY_FIXTURE','TRUSTED_GO_RACE_FIXTURE','TRUSTED_NATIVE_COVERAGE_FUZZ_FIXTURE','TRUSTED_INTEGER_PIPELINE_RUNTIME_FIXTURE','STATIC_REVIEWED_INTEGER_INTERVAL','STATIC_REVIEWED_INTEGER_PIPELINE_MODELS','STATIC_REVIEWED_MONOTONE_LOOP_BOUND','STATIC_REVIEWED_FINITE_SOURCE_SPECIFICATION','STATIC_REVIEWED_FIXED_ARTIFACT_PROVENANCE','STATIC_REVIEWED_GENERATED_AST_ORIGIN','STATIC_REVIEWED_FIXED_PRIVACY_CONTROLS','STATIC_REVIEWED_DECLARED_PRIVACY_FLOW','STATIC_REVIEWED_NATIVE_DEPENDENCY_IMPACT','STATIC_SIGNED_HCIE_MAP_COVERAGE'].includes(observation.evidenceKind))&&
      !await journal.verifyStoredObservation({runId:observation.runId,observation,signal}))return false;
   return !signal?.aborted&&await verifyObservation(observation,...args)===true&&!signal?.aborted;
  }
 });
}
