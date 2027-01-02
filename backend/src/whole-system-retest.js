import {compareReviewedAccessibilityRevisions, compareReviewedTransactionRevisions} from './assessment-execution-profiles.js';
import {createHash} from 'node:crypto';
import {isDeepStrictEqual} from 'node:util';
import {AccessError,requirePermission} from './api-access.js';
import {normalizeProjectExecutionScope,sameProjectExecutionScope} from './project-execution-scope.js';
import {createTraceabilityPlan} from './requirement-traceability.js';
import {journalPlanScopeDigest,wholeSystemScopeContextSha256} from './whole-system-cycle-scope.js';
import {compareReviewedHttpRevisions} from './http-contract-profile.js';
import {compareReviewedPropertyRevisions} from './property-execution-profile.js';
import {compareReviewedRecoveryRevisions, compareReviewedSupplyChainRevisions} from './recovery-supply-profiles.js';
import {compareReviewedSqliteRevisions} from './sqlite-reference-profile.js';

const comparators = Object.freeze({
  http: compareReviewedHttpRevisions,
  sqlite: compareReviewedSqliteRevisions,
  property: compareReviewedPropertyRevisions,
  recovery: compareReviewedRecoveryRevisions,
  accessibility: compareReviewedAccessibilityRevisions,
  transaction: compareReviewedTransactionRevisions,
  'supply-chain': compareReviewedSupplyChainRevisions,
});
const digest = observation => createHash('sha256').update(JSON.stringify(observation)).digest('hex');
const scopeOf = property => ({
  assumptions: property.assumptions,
  componentIds: property.components.map(component => component.id).sort(),
});

const id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const validId=value=>typeof value==='string'&&id.test(value);
const scopeOfJournal=journal=>normalizeProjectExecutionScope(typeof journal?.scope==='function'?journal.scope():null);

function registeredCycle(entry, trace, projectScope) {
  if(!sameProjectExecutionScope(projectScope,normalizeProjectExecutionScope(entry?.registry?.scope))||
     typeof entry.registry?.plan!=='function'||!validId(entry.cycleId)||typeof entry.journal.findPlanRun!=='function'||
     !Array.isArray(entry.registry.profiles)||entry.registry.profiles.length>500)throw Error('Registered project retest cycle required');
  const enrolled=entry.registry.plan(entry.requirements);
  const plan=createTraceabilityPlan(enrolled.plan);
  if(plan.planSha256!==enrolled.plan.planSha256||plan.revisionSha256!==trace.revisionSha256||
     trace.runtimePlanSha256!==plan.planSha256)throw Error('Retest plan scope mismatch');

  // These manifests are operator enrollment inputs, not submitted report
  // assertions. Explicit formal obligations disambiguate the original
  // cycle identity even when the report contains no formal receipt.
  const manifest=structuredClone(entry.propertyManifest);
  if(manifest?.revisionSha256!==plan.revisionSha256||!Array.isArray(manifest.properties)||
     manifest.properties.length!==trace.properties.length||manifest.properties.length!==plan.requirements.length)
    throw Error('Retest property manifest scope mismatch');
  const byProperty=new Map(),formalByProperty=new Map();
  for(const property of manifest.properties){
    if(!validId(property?.id)||byProperty.has(property.id)||!Array.isArray(property.assumptions)||
       property.assumptions.length>100||!property.assumptions.every(value=>typeof value==='string'&&value.length>0&&value.length<=1000)||
       !Array.isArray(property.componentIds)||property.componentIds.length<1||property.componentIds.length>100||
       new Set(property.componentIds).size!==property.componentIds.length||!property.componentIds.every(validId)||
       !Array.isArray(property.formalComponentIds)||new Set(property.formalComponentIds).size!==property.formalComponentIds.length||
       !property.formalComponentIds.every(value=>property.componentIds.includes(value)))
      throw Error('Invalid retest property manifest');
    byProperty.set(property.id,property);
    formalByProperty.set(property.id,[...property.formalComponentIds].sort());
  }
  if(plan.requirements.some(requirement=>!byProperty.has(requirement.id)))throw Error('Retest property requirements mismatch');
  // The trace must match the registered manifest in its original order,
  // including assumptions and every component identity.
  for(let i=0;i<manifest.properties.length;i++){
    const required=manifest.properties[i],observed=trace.properties[i];
    if(required.id!==observed.id||!isDeepStrictEqual(required.assumptions,observed.assumptions)||
       !isDeepStrictEqual(required.componentIds,observed.components.map(link=>link.id)))
      throw Error('Retest property manifest scope mismatch');
  }

  const byTest=new Map(),componentByTest=new Map(),profileIds=new Map();
  const profiles=new Map(entry.registry.profiles.map(profile=>[profile.id,profile]));
  if(profiles.size!==entry.registry.profiles.length||!Array.isArray(enrolled.bindings)||enrolled.bindings.length!==plan.tests.length)
    throw Error('Invalid registered retest bindings');
  for(const binding of enrolled.bindings){
    const test=plan.tests.find(test=>test.id===binding?.testId),profile=profiles.get(binding?.profileId);
    if(!test||!profile||byTest.has(test.id)||profile.definitionSha256!==test.definitionSha256||
       binding.definitionSha256!==test.definitionSha256||binding.environmentId!==test.environmentId||
       !validId(binding.componentId)||!test.requirementIds.every(value=>byProperty.get(value).componentIds.includes(binding.componentId)))
      throw Error('Invalid registered retest binding');
    byTest.set(test.id,{test,profile,componentId:binding.componentId});
    componentByTest.set(test.id,binding.componentId);
    profileIds.set(test.id,profile.id);
  }
  // No omitted or re-labelled enrolled test may shrink the property.
  for(const property of trace.properties){
    const expected=plan.tests.filter(test=>test.requirementIds.includes(property.id)).map(test=>test.id).sort();
    const checks=property.reviewedRuntime?.tests??[];
    if(!isDeepStrictEqual(expected,checks.map(check=>check.testId).sort())||
       checks.some(check=>byTest.get(check.testId)?.componentId!==check.componentId))
      throw Error('Retest check mapping mismatch');
  }
  const context=wholeSystemScopeContextSha256({projectScope,properties:trace.properties,componentByTest,formalByProperty});
  return {byTest,formalByProperty,scopeDigest:journalPlanScopeDigest(plan.planSha256,profileIds,context),cycleId:entry.cycleId};
}

function loadEvidence(check, revisionSha256, journal, profile, cycle) {
  if (!check?.evidence || !['PASSED', 'FAILED'].includes(check.status)) return null;
  let record;
  try{
    if(cycle){
      record=journal.findPlanRun({cycleId:cycle.cycleId,scopeDigest:cycle.scopeDigest,testId:check.testId});
      if(record?.runId!==check.evidence.runId||record.result?.observation?.environmentId!==cycle.byTest.get(check.testId)?.test.environmentId)return null;
    }else record = journal.get(check.evidence.runId);
  }catch{return null;}
  const observation = record?.result?.observation;
  if (!observation || record?.state !== 'VERIFIED' || record.integrity !== true || record.revisionSha256 !== revisionSha256 ||
      record.profileId !== profile.id || record.definitionSha256 !== profile.definitionSha256 ||
      observation.runId !== check.evidence.runId || observation.testId !== check.testId ||
      observation.status !== check.status || observation.evidenceId !== check.evidenceId ||
      observation.evidenceId !== check.evidence.evidenceId ||
      digest(observation) !== check.evidence.evidenceSha256) return null;
  return {profile, record};
}

// The report supplies references only. Project-scoped journals and registered
// profiles come from the operator, and each adapter repeats its own review.
export async function compareWholeSystemRetest({before, after, bindings, checkCapacity, signal, principal} = {}) {
  const revisions = [before, after].map(entry => structuredClone(entry?.report?.propertyTrace));
  const [baseline, candidate] = revisions;
  if (revisions.some(trace => !/^[a-f0-9]{64}$/.test(trace?.revisionSha256 ?? '') ||
      !Array.isArray(trace.properties) || trace.properties.length<1|| trace.properties.length > 100||
      new Set(trace.properties.map(property=>property?.id)).size!==trace.properties.length||
      trace.properties.some(property=>!validId(property?.id)||!Array.isArray(property.assumptions)||
       !Array.isArray(property.components)||property.components.length<1||property.components.length>100||
       new Set(property.components.map(link=>link?.id)).size!==property.components.length||
       property.components.some(link=>!validId(link?.id))||
       (property.reviewedRuntime!==undefined&&(!Array.isArray(property.reviewedRuntime.tests)||property.reviewedRuntime.tests.length>500||
        new Set(property.reviewedRuntime.tests.map(check=>check?.testId)).size!==property.reviewedRuntime.tests.length||
        property.reviewedRuntime.tests.some(check=>!validId(check?.testId)))))) ||
      typeof before?.journal?.get !== 'function' || typeof after?.journal?.get !== 'function' ||
      typeof checkCapacity !== 'function' || !Array.isArray(bindings) || bindings.length > 100) {
    throw Error('Registered revision reports and journals required');
  }
  if (baseline.revisionSha256 === candidate.revisionSha256) throw Error('Distinct revisions required');
  const projectScope=scopeOfJournal(before.journal);
  if(!sameProjectExecutionScope(projectScope,scopeOfJournal(after.journal)))throw Error('Retest journal project scope mismatch');
  let originalCycle,correctedCycle;
  if(projectScope){
    if(principal?.local!==false||principal.tenantId!==projectScope.tenantId||
       !Array.isArray(principal.projects)||!principal.projects.includes(projectScope.projectId))
      throw new AccessError(403,'ACCESS_DENIED');
    requirePermission(principal,'runs:read',projectScope.projectId);
    originalCycle=registeredCycle(before,baseline,projectScope);
    correctedCycle=registeredCycle(after,candidate,projectScope);
  }else if(principal!==undefined)throw Error('Principal requires project-scoped retest journals');
  const registered = new Map();
  for (const binding of bindings) {
    if (!Object.hasOwn(comparators, binding?.kind) || !validId(binding.testId) || registered.has(binding.testId)) {
      throw Error('Invalid retest profile binding');
    }
    if(projectScope){
      if(binding.beforeProfile!==undefined||binding.afterProfile!==undefined)throw Error('Scoped retest profiles come from registered cycles');
      const left=originalCycle.byTest.get(binding.testId),right=correctedCycle.byTest.get(binding.testId);
      if(!left||!right)throw Error('Retest profile not enrolled on both revisions');
      registered.set(binding.testId,{...binding,beforeProfile:left.profile,afterProfile:right.profile});
    }else{
      if(!binding.beforeProfile||!binding.afterProfile)throw Error('Invalid retest profile binding');
      registered.set(binding.testId, {...binding});
    }
  }
  const properties = [];
  const comparisons = new Map();
  const priorProperties = new Map(baseline.properties.map(property => [property.id, property]));
  for (const property of candidate.properties) {
    const prior = priorProperties.get(property.id);
    priorProperties.delete(property.id);
    const checks = [];
    const coveredComponents = new Set();
    const scopeMatches = prior && isDeepStrictEqual(scopeOf(prior), scopeOf(property)) &&
      (!projectScope||isDeepStrictEqual(originalCycle.formalByProperty.get(property.id),correctedCycle.formalByProperty.get(property.id)));
    if (scopeMatches) {
      const priorChecks = new Map((prior.reviewedRuntime?.tests ?? []).map(check => [check.testId, check]));
      for (const check of property.reviewedRuntime?.tests ?? []) {
        const priorCheck = priorChecks.get(check.testId);
        priorChecks.delete(check.testId);
        const binding = registered.get(check.testId);
        let comparison = {status: 'NOT_COMPARABLE', checks: []};
        if (binding && priorCheck && priorCheck.componentId === check.componentId && check.componentId !== null) {
          const original = loadEvidence(priorCheck, baseline.revisionSha256, before.journal, binding.beforeProfile,originalCycle);
          const retest = loadEvidence(check, candidate.revisionSha256, after.journal, binding.afterProfile,correctedCycle);
          if (!original || !retest) comparison.status = 'UNVERIFIED_EVIDENCE';
          else {
            const key = JSON.stringify([check.testId, original.record.runId, retest.record.runId]);
            if (!comparisons.has(key)) {
              if (comparisons.size >= 100) {
                comparison = {status: 'COMPARISON_BUDGET', checks: []};
              } else {
                comparison = signal?.aborted || await checkCapacity() !== true || signal?.aborted
                  ? {status: 'CAPACITY_OR_CANCELLATION', checks: []}
                  : await comparators[binding.kind]({before: original, after: retest, signal});
                comparisons.set(key, comparison);
              }
            } else {
              comparison = comparisons.get(key);
            }
          }
        }
        if (comparison.status === 'REVIEWED_COMPARISON') coveredComponents.add(check.componentId);
        checks.push({testId: check.testId, ...comparison});
      }
      for (const testId of priorChecks.keys()) checks.push({testId, status: 'NOT_COMPARABLE', checks: []});
    }
    const status = scopeMatches && checks.length && checks.every(check => check.status === 'REVIEWED_COMPARISON') &&
      property.components.every(component => coveredComponents.has(component.id))
      ? 'REVIEWED_COMPARISON' : 'UNRESOLVED';
    properties.push({id: property.id, status, checks});
  }
  for (const id of priorProperties.keys()) properties.push({id, status: 'UNRESOLVED', checks: []});
  return {
    schemaVersion: 1, beforeRevisionSha256: baseline.revisionSha256, afterRevisionSha256: candidate.revisionSha256,
    properties, ...(projectScope?{projectScope:{...projectScope}}:{}),
    comparisonScope:'REVIEWED_RUNTIME_ONLY',formalEvidenceCompared:false,
    productionReady: false, deploymentAuthorized: false,
  };
}
