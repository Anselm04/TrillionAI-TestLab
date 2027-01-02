import {planWholeSystemDependencyReview} from './whole-system-dependency-review.js';
import {createHash} from 'node:crypto';
import {AccessError, requirePermission} from './api-access.js';
import {normalizeProjectExecutionScope, sameProjectExecutionScope} from './project-execution-scope.js';
import {coordinateJournalTests} from './journal-coordinator.js';
import {wholeSystemScopeContextSha256,wholeSystemFormalCycleSha256,journalPlanScopeDigest} from './whole-system-cycle-scope.js';
import { technologyIntelligenceRequirements } from './technology-intelligence-evidence.js';
import { mathematicalAssuranceGaps } from './mathematical-toolchain-gate.js';
import { createReviewedNodeTraceVerifier, createReviewedPythonProjectTraceVerifier, createTraceabilityPlan, evaluateTraceability } from './requirement-traceability.js';

const componentLimit = 100;
const validDigest = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const validId = value => typeof value === 'string' && value.length > 0 && value.length <= 200;

function traceProperties(manifest, components, {formal = false} = {}) {
  if (!validDigest(manifest?.revisionSha256) || !Array.isArray(manifest.properties) ||
      manifest.properties.length < 1 || manifest.properties.length > componentLimit) {
    throw Error('Invalid whole-system property manifest');
  }
  const {revisionSha256} = manifest;
  const byId = new Map(components.map(component => [component.id, component]));
  if (byId.size !== components.length) throw Error('Duplicate component identity');

  const propertyIds = new Set();
  const properties = manifest.properties.map(property => {
    if (!validId(property?.id) || !Array.isArray(property.componentIds) ||
        property.componentIds.length < 1 || property.componentIds.length > componentLimit ||
        !Array.from(property.componentIds).every(validId) ||
        new Set(property.componentIds).size !== property.componentIds.length ||
        !Array.isArray(property.assumptions) || property.assumptions.length > componentLimit ||
        !Array.from(property.assumptions).every(item => typeof item === 'string' && item.length > 0 && item.length <= 1000)) {
      throw Error('Invalid whole-system property requirement');
    }
    if (propertyIds.has(property.id)) throw Error('Duplicate property identity');
    propertyIds.add(property.id);
    const links = property.componentIds.map(id => {
      const component = byId.get(id);
      if (!component) return {id, status: 'MISSING_COMPONENT', evidenceSha256: null};
      const evidenceSha256 = formal && Object.hasOwn(component, 'formalEvidenceSha256')
        ? component.formalEvidenceSha256 : component.evidenceSha256;
      if (!validDigest(evidenceSha256) || !validDigest(component.revisionSha256)) {
        return {id, status: 'MISSING_EVIDENCE_REFERENCE', evidenceSha256: null};
      }
      if (component.revisionSha256 !== revisionSha256) {
        return {id, status: 'REVISION_MISMATCH', evidenceSha256: null};
      }
      return {id, status: 'EVIDENCE_REFERENCE_RECORDED', evidenceSha256};
    });
    return {id: property.id, status: 'NOT_ASSURED', assumptions: [...property.assumptions], components: links};
  });
  if (propertyIds.size !== properties.length) throw Error('Invalid whole-system property requirement');
  return {revisionSha256, independentVerification: 'NOT_PERFORMED', properties};
}


/**
 * Whole-system assurance refuses to turn partial component evidence into a
 * pass. Catalog semantic analysis stays unimplemented. This is not a proof
 * and it does not execute a customer run.
 */
export function assessWholeSystem({components, catalogSemanticAnalysis, propertyManifest} = {}) {
  if (catalogSemanticAnalysis !== 'NOT_IMPLEMENTED') {
    throw Error('Whole-system assessment cannot upgrade catalog semantic analysis');
  }
  if (!Array.isArray(components) || components.length > componentLimit) {
    throw Error('Invalid whole-system components');
  }
  const accepted = [];
  for (const component of components) {
    if (!component || !validId(component.id) ||
        component.executed === true || component.semanticAnalysis !== 'NOT_IMPLEMENTED' ||
        component.proof !== 'NOT_A_PROOF' || component.wholeSystem !== 'NOT_ASSURED' ||
        component.runStatus !== 'NOT_EXECUTED') {
      throw Error('Component evidence makes a stronger claim than the assessment allows');
    }
    accepted.push({
      id: component.id,
      language: typeof component.language === 'string' ? component.language : null,
      status: typeof component.status === 'string' ? component.status : null,
    });
  }
  return {
    schemaVersion: 1,
    wholeSystem: 'NOT_ASSURED',
    proof: 'NOT_A_PROOF',
    semanticAnalysis: 'NOT_IMPLEMENTED',
    productionReady: false,
    executed: false,
    runStatus: 'NOT_EXECUTED',
    components: accepted,
    ...(propertyManifest === undefined ? {} : {propertyTrace: traceProperties(propertyManifest, components)}),
    gaps: [
      {id: 'LANG-05', status: 'NOT_IMPLEMENTED'},
      {id: 'LANG-25', status: 'NOT_ASSURED'},
      {id: 'LANG-50', status: 'NOT_ASSURED'},
      {id: 'LANG-29', status: 'PARTIAL_NOT_QUALIFIED'},
      {id: 'LANG-30', status: 'PARTIAL_NOT_QUALIFIED'},
      {id: 'LANG-36', status: 'PARTIAL_NOT_QUALIFIED'},
      {id: 'LANG-46', status: 'PARTIAL_NOT_QUALIFIED'},
      {id: 'FV-01', status: 'PARTIAL_NOT_IMPLEMENTATION_LINKED'},
      {id: 'FV-07', status: 'PENDING'},
      {id: 'HOST_CONTAINMENT', status: 'OUTSTANDING'},
      {id: 'KEY_CUSTODY', status: 'OUTSTANDING'},
      ...technologyIntelligenceRequirements.map(id => ({id, status: 'NOT_INDEPENDENTLY_QUALIFIED'})),
      ...mathematicalAssuranceGaps(),
    ],
    coverage: {
      aggregation: 'REFUSED',
      reason: 'Partial component evidence is not a universal pass',
    },
  };
}

// The operator supplies the protected catalog and authenticated principal.
// Component input can reference a receipt but cannot supply its verdict.
export async function assessWholeSystemFormalEvidence(input, {catalog, principal, projectScope:requestedScope, cycleSha256, formalByProperty} = {}) {
  const projectScope=normalizeProjectExecutionScope(requestedScope);
  if(projectScope){
    if(principal?.local!==false||principal.tenantId!==projectScope.tenantId||
       !Array.isArray(principal.projects)||!principal.projects.includes(projectScope.projectId))
      throw new AccessError(403,'ACCESS_DENIED');
    requirePermission(principal,'runs:read',projectScope.projectId);
    if(typeof catalog?.getForComponent!=='function'||!validDigest(cycleSha256))
      throw Error('Scoped formal component catalog and exact cycle required');
  }else if(typeof catalog?.get!=='function'||cycleSha256!==undefined)throw Error('Registered formal results catalog required');

  const report = assessWholeSystem(input);
  if (!report.propertyTrace) throw Error('Whole-system property manifest required');
  const trace = traceProperties(input.propertyManifest, input.components, {formal: true});
  report.propertyTrace = trace;
  const authorized = structuredClone(principal);
  const registrations = new Map(input.components.map(component => [component.id, component.formalRunId]));
  const results = new Map();
  for (const property of trace.properties) {
    for (const link of property.components) {
      if (link.status !== 'EVIDENCE_REFERENCE_RECORDED') continue;
      if(projectScope&&formalByProperty&&!formalByProperty.get(property.id)?.includes(link.id))continue;
      const runId = registrations.get(link.id);
      if (!validId(runId)) {
        link.status = 'MISSING_FORMAL_REGISTRATION';
        continue;
      }
      const key=projectScope?JSON.stringify([runId,property.id,link.id]):runId;
      if (!results.has(key)) {
        try {
          const receipt=projectScope
            ?await catalog.getForComponent(authorized,runId,{scope:projectScope,componentId:link.id,propertyId:property.id,
              revisionSha256:trace.revisionSha256,cycleSha256})
            :await catalog.get(authorized,runId);
          results.set(key,receipt);
        } catch (error) {
          if (error?.code !== 'FORMAL_EVIDENCE_UNAVAILABLE') throw error;
          results.set(key, null);
        }
      }
      const receipt = results.get(key);
      if (!receipt) {
        link.status = 'FORMAL_RESULT_UNAVAILABLE';
      } else if (receipt.runId !== runId || receipt.evidenceSha256 !== link.evidenceSha256 ||
          receipt.revisionSha256 !== trace.revisionSha256 || !Array.isArray(receipt.requirementIds) ||
          !receipt.requirementIds.includes(property.id)||
          (projectScope&&(receipt.assurance?.projectId!==projectScope.projectId||
            receipt.assurance?.componentId!==link.id||receipt.assurance?.cycleSha256!==cycleSha256))) {
        link.status = 'FORMAL_BINDING_MISMATCH';
      } else {
        link.formalStatus = receipt.status;
        link.modelSha256 = receipt.modelSha256;
        link.bound = receipt.bound;
        if (receipt.review === 'INDEPENDENTLY_REPRODUCED' && receipt.implementation) {
          link.implementation = receipt.implementation;
        }
        if (receipt.review !== 'INDEPENDENTLY_REPRODUCED') link.status = 'FORMAL_INCONCLUSIVE';
        else if (receipt.status === 'DISPROVEN_WITH_COUNTEREXAMPLE') link.status = 'MODEL_COUNTEREXAMPLE';
        else if (['PROVEN_WITHIN_STATED_ASSUMPTIONS', 'BOUNDED_VERIFICATION_PASSED'].includes(receipt.status)) {
          link.status = 'MODEL_EVIDENCE_REVIEWED';
        } else link.status = 'FORMAL_INCONCLUSIVE';
      }
    }
  }
  if (results.size) trace.independentVerification = 'FORMAL_CATALOG_CHECKED';
  return report;
}

// Authorization is checked before dispatch, but a verified receipt can be
// revoked, removed or corrupted while independent runtime review is pending.
// Require the same scoped receipt at final assessment; neither a replacement
// nor a newly restored receipt may silently close an in-flight review.
async function revalidateFormalEvidence(input, options, initial) {
  const current = await assessWholeSystemFormalEvidence(input, options);
  const previous = new Map(initial.propertyTrace.properties.map(property => [property.id,
    new Map(property.components.map(link => [link.id,link]))]));
  for (const property of current.propertyTrace.properties) {
    for (const link of property.components) {
      const former = previous.get(property.id).get(link.id);
      if (JSON.stringify(former) === JSON.stringify(link)) continue;
      const currentStatus = link.status;
      // Do not expose a current positive verdict if it was not verified at
      // both boundaries. Preserve known negative evidence as a finding,
      // explicitly identified as observed before custody changed.
      delete link.formalStatus;
      delete link.modelSha256;
      delete link.bound;
      delete link.implementation;
      link.status = 'FORMAL_REVALIDATION_FAILED';
      link.formalRevalidation = {initialStatus:former.status,currentStatus,
        previouslyObservedCounterexample:former.status === 'MODEL_COUNTEREXAMPLE' || currentStatus === 'MODEL_COUNTEREXAMPLE'};
    }
  }
  return current;
}

// Trusted operator workflow. The journal is scoped to the admitted project,
// and the plan and component mappings come from the registered test policy.
export async function runWholeSystemAssurance(input, {
  plan, bindings, registry, requirements, journal, cycleId, checkCapacity, signal, maxTests, formalEvidence, nodeRuntime, principal, dependencyReview,
} = {}) {
  const projectScope = normalizeProjectExecutionScope(registry?.scope);
  const journalScope = normalizeProjectExecutionScope(typeof journal?.scope === 'function' ? journal.scope() : null);
  if (!sameProjectExecutionScope(projectScope,journalScope)) throw Error('Reviewed execution scope mismatch');
  if (projectScope) {
    if (principal?.local !== false || principal.tenantId !== projectScope.tenantId ||
        !Array.isArray(principal.projects) || !principal.projects.includes(projectScope.projectId)) throw new AccessError(403,'ACCESS_DENIED');
    requirePermission(principal,'runs:read',projectScope.projectId);
    requirePermission(principal,'runs:submit',projectScope.projectId);
    if (formalEvidence !== undefined) {
      // Use the same authenticated principal for all formal catalog lookups.
      if (formalEvidence.principal !== undefined && (formalEvidence.principal.tenantId !== principal.tenantId || formalEvidence.principal.userId !== principal.userId))
        throw new AccessError(403,'ACCESS_DENIED');
      formalEvidence = {...formalEvidence, principal};
    }
  } else if (principal !== undefined) {
    throw Error('Principal requires a project-scoped reviewed registry and journal');
  }
  // Operator-enrolled profiles can supply the canonical plan and its bindings.
  // Do not permit an alternate caller mapping to override that enrollment.
  if (registry !== undefined) {
    if (plan !== undefined || bindings !== undefined || typeof registry?.plan !== 'function') {
      throw Error('Ambiguous reviewed capability plan');
    }
    ({plan, bindings} = registry.plan(requirements));
  } else if (requirements !== undefined) {
    throw Error('Reviewed capability registry required');
  }
  const submitted = structuredClone(input);
  const approvedPlan = createTraceabilityPlan(plan);
  const approvedBindings = structuredClone(bindings);
  const assessment = assessWholeSystem(submitted);
  const trace = assessment.propertyTrace;
  if (!validId(cycleId) || plan.planSha256 !== approvedPlan.planSha256 ||
      trace?.revisionSha256 !== approvedPlan.revisionSha256 || !Array.isArray(approvedBindings) ||
      approvedBindings.length > 500) {
    throw Error('Invalid whole-system execution plan');
  }

  const properties = new Map(trace.properties.map(property => [property.id, property]));
  const components = new Map(submitted.components.map(component => [component.id, component]));
  const tests = new Map(approvedPlan.tests.map(test => [test.id, test]));
  const formalByProperty = new Map();
  for (const property of submitted.propertyManifest.properties) {
    const formalIds = property.formalComponentIds ?? property.componentIds.filter(id =>
      components.get(id)?.formalRunId !== undefined || components.get(id)?.formalEvidenceSha256 !== undefined);
    if (!Array.isArray(formalIds) || formalIds.length > property.componentIds.length ||
        new Set(formalIds).size !== formalIds.length || !Array.from(formalIds).every(id => property.componentIds.includes(id))) {
      throw Error('Formal component is outside the registered property scope');
    }
    formalByProperty.set(property.id, [...formalIds].sort());
  }
  if (approvedPlan.requirements.length !== properties.size ||
      approvedPlan.requirements.some(requirement => !properties.has(requirement.id))) {
    throw Error('Traceability requirements must match the whole-system property manifest');
  }
  const componentByTest = new Map();
  for (const binding of approvedBindings) {
    const test = tests.get(binding?.testId);
    const component = components.get(binding?.componentId);
    if (!test || !component || componentByTest.has(test.id) || component.revisionSha256 !== trace.revisionSha256 ||
        !test.requirementIds.every(id => properties.get(id).components.some(link => link.id === component.id))) {
      throw Error('Test binding is outside the registered property scope');
    }
    componentByTest.set(test.id, component.id);
  }
  const dependencyPriority = dependencyReview === undefined ? undefined : planWholeSystemDependencyReview({
    enrollment:dependencyReview, projectScope,plan:approvedPlan,componentByTest,components,
  });
  // Resolve formal references before dispatch so authorization errors cannot
  // leave an unexpectedly executed cycle. Runtime verification comes from the
  // journal, including fresh review of reused observations.
  const scopeContextSha256 = wholeSystemScopeContextSha256({
    projectScope,properties:trace.properties,componentByTest,formalByProperty,
  });
  const cycleSha256=projectScope?wholeSystemFormalCycleSha256({
    cycleId,planSha256:approvedPlan.planSha256,scopeContextSha256,
  }):undefined;
  const formalOptions = formalEvidence === undefined ? undefined : {...formalEvidence,
    ...(projectScope?{projectScope,cycleSha256,formalByProperty}:{}),
  };
  const initialReport = formalOptions === undefined
    ? assessment : await assessWholeSystemFormalEvidence(submitted, formalOptions);
  const evidenceByTest = new Map();
  const execution = await coordinateJournalTests({
    plan: approvedPlan, bindings: approvedBindings, journal, cycleId, scopeContextSha256,
    checkCapacity, signal, maxTests, nodeRuntime,priorityTestIds:dependencyPriority?.orderedTestIds,
    verifyObservation(observation) {
      evidenceByTest.set(observation.testId, {
        runId: observation.runId,
        evidenceId: observation.evidenceId,
        evidenceSha256: createHash('sha256').update(JSON.stringify(observation)).digest('hex'),
        ...(['STATIC_NATIVE_SEMANTIC_FIXTURE','STATIC_REVIEWED_INTEGER_INTERVAL','STATIC_REVIEWED_INTEGER_PIPELINE_MODELS','STATIC_REVIEWED_MONOTONE_LOOP_BOUND','STATIC_REVIEWED_FINITE_SOURCE_SPECIFICATION','STATIC_REVIEWED_FIXED_ARTIFACT_PROVENANCE','STATIC_REVIEWED_GENERATED_AST_ORIGIN','STATIC_REVIEWED_FIXED_PRIVACY_CONTROLS','STATIC_REVIEWED_DECLARED_PRIVACY_FLOW','STATIC_REVIEWED_NATIVE_DEPENDENCY_IMPACT','STATIC_SIGNED_HCIE_MAP_COVERAGE','TRUSTED_NATIVE_ABI_RESOURCE_FIXTURE','TRUSTED_NATIVE_WIRE_FIXTURE','TRUSTED_WASM_HOST_FIXTURE','TRUSTED_LOCAL_DEPENDENCY_FIXTURE','TRUSTED_CROSS_LANGUAGE_FLOW_FIXTURE','TRUSTED_NATIVE_NUMERICAL_FIXTURE','TRUSTED_NATIVE_TRANSLATION_FIXTURE','TRUSTED_GENERATED_TYPESCRIPT_FIXTURE','TRUSTED_NATIVE_MACRO_FIXTURE','TRUSTED_HDL_TIMING_TRACE_FIXTURE','TRUSTED_V8_JIT_FIXTURE','TRUSTED_JAVA_JIT_FIXTURE','TRUSTED_NATIVE_DEADLINE_TRACE_FIXTURE','TRUSTED_NATIVE_RUNTIME_PROTOCOL_FIXTURE','TRUSTED_NATIVE_CONCURRENCY_FIXTURE','TRUSTED_GO_RACE_FIXTURE','TRUSTED_NATIVE_COVERAGE_FUZZ_FIXTURE','TRUSTED_INTEGER_PIPELINE_RUNTIME_FIXTURE'].includes(observation.evidenceKind)&&observation.executedCustomerSource===false?{evidenceKind:observation.evidenceKind,executedCustomerSource:false,...(observation.evidenceKind==='STATIC_SIGNED_HCIE_MAP_COVERAGE'&&['DISTINCT_ENROLLED_MAP_SIGNATURES_VERIFIED','SIGNED_MAP_REVIEW_INCOMPLETE'].includes(observation.reviewAuthority)?{reviewAuthority:observation.reviewAuthority}:{}),...(['TRUSTED_NATIVE_ABI_RESOURCE_FIXTURE','TRUSTED_NATIVE_WIRE_FIXTURE','TRUSTED_WASM_HOST_FIXTURE','TRUSTED_LOCAL_DEPENDENCY_FIXTURE','TRUSTED_CROSS_LANGUAGE_FLOW_FIXTURE','TRUSTED_NATIVE_NUMERICAL_FIXTURE','TRUSTED_NATIVE_TRANSLATION_FIXTURE','TRUSTED_GENERATED_TYPESCRIPT_FIXTURE','TRUSTED_NATIVE_MACRO_FIXTURE','TRUSTED_HDL_TIMING_TRACE_FIXTURE','TRUSTED_V8_JIT_FIXTURE','TRUSTED_JAVA_JIT_FIXTURE','TRUSTED_NATIVE_DEADLINE_TRACE_FIXTURE','TRUSTED_NATIVE_RUNTIME_PROTOCOL_FIXTURE','TRUSTED_NATIVE_CONCURRENCY_FIXTURE','TRUSTED_GO_RACE_FIXTURE','TRUSTED_NATIVE_COVERAGE_FUZZ_FIXTURE','TRUSTED_INTEGER_PIPELINE_RUNTIME_FIXTURE'].includes(observation.evidenceKind)&&observation.executedTrustedFixture===true?{executedTrustedFixture:true}:{})}:{}),
      });
      return true;
    },
  });

  const report = formalOptions === undefined ? initialReport
    : await revalidateFormalEvidence(submitted, formalOptions, initialReport);
  const unresolvedRequirements = [];
  for (const property of report.propertyTrace.properties) {
    const requirement = execution.coverage.requirements.find(item => item.id === property.id);
    const runtimeTests = requirement.checks.map(check => ({
      ...check,
      componentId: componentByTest.get(check.testId) ?? null,
      evidence: check.evidenceId ? evidenceByTest.get(check.testId) : null,
    }));
    const covered = new Set(runtimeTests.filter(test => test.status === 'PASSED').map(test => test.componentId));
    const unresolvedComponents = property.components.filter(link => !covered.has(link.id)).map(link => link.id);
    const formalLinks = property.components.filter(link => formalByProperty.get(property.id).includes(link.id));
    const formalComplete = formalLinks.every(link => link.status === 'MODEL_EVIDENCE_REVIEWED');
    const modelCounterexample = formalLinks.some(link => link.status === 'MODEL_COUNTEREXAMPLE' || link.formalRevalidation?.previouslyObservedCounterexample);
    property.reviewedRuntime = {status: requirement.status, tests: runtimeTests, unresolvedComponents};
    property.evidenceStatus = requirement.status === 'FAILED' || modelCounterexample ? 'REVIEWED_FINDING'
      : requirement.status === 'PASSED' && unresolvedComponents.length === 0 && formalComplete
        ? 'DECLARED_CHECKS_REVIEWED' : 'UNRESOLVED';
    if (property.evidenceStatus !== 'DECLARED_CHECKS_REVIEWED') {
      unresolvedRequirements.push({id: property.id, status: property.evidenceStatus});
    }
  }
  return {
    ...report,
    propertyTrace: {...report.propertyTrace, runtimePlanSha256: approvedPlan.planSha256,
      ...(projectScope?{formalCycleSha256:cycleSha256}:{})},
    execution,
    ...(dependencyPriority===undefined?{}:{dependencyReview:dependencyPriority}),
    unresolvedRequirements,
  };
}


// Runtime observations are linked through the operator's approved trace plan
// and the registered runtime's protected worker and reviewer evidence store.
export async function assessWholeSystemReviewedRuntime(input, {
  plan, bindings, runtime, formalEvidence, registry, requirements, principal, journal, cycleId,
} = {}) {
  const projectScope = normalizeProjectExecutionScope(runtime?.scope);
  const registryScope = normalizeProjectExecutionScope(registry?.scope);
  if (!sameProjectExecutionScope(projectScope, registryScope)) throw Error('Reviewed runtime scope mismatch');
  if (projectScope) {
    if (principal?.local !== false || principal.tenantId !== projectScope.tenantId ||
        !Array.isArray(principal.projects) || !principal.projects.includes(projectScope.projectId)) {
      throw new AccessError(403,'ACCESS_DENIED');
    }
    // This is a read-only assessment of existing receipts, not dispatch.
    requirePermission(principal,'runs:read',projectScope.projectId);
    if (formalEvidence !== undefined) {
      if (formalEvidence.principal !== undefined &&
          (formalEvidence.principal.tenantId !== principal.tenantId || formalEvidence.principal.userId !== principal.userId)) {
        throw new AccessError(403,'ACCESS_DENIED');
      }
      formalEvidence = {...formalEvidence, principal};
    }
  } else if (principal !== undefined) {
    throw Error('Principal requires a project-scoped reviewed registry and runtime');
  }
  if (registry !== undefined) {
    if (plan !== undefined || bindings !== undefined || typeof registry?.plan !== 'function') {
      throw Error('Ambiguous reviewed capability plan');
    }
    ({plan, bindings} = registry.plan(requirements));
    // The registry represents one immutable source revision.
    bindings = bindings.map(binding => ({...binding, revisionSha256:plan.revisionSha256}));
  } else if (requirements !== undefined) {
    throw Error('Reviewed capability registry required');
  }
  const submitted = structuredClone(input);
  const approvedPlan = createTraceabilityPlan(plan);
  const approvedBindings = structuredClone(bindings);
  const assessment = assessWholeSystem(submitted);
  const propertyTrace = assessment.propertyTrace;
  if (!propertyTrace || plan?.planSha256 !== approvedPlan.planSha256 ||
      approvedPlan.revisionSha256 !== propertyTrace.revisionSha256 ||
      !Array.isArray(approvedBindings) || approvedBindings.length > 500) {
    throw Error('Reviewed runtime plan must match the property manifest revision');
  }
  const properties = new Map(propertyTrace.properties.map(property => [property.id, property]));
  const tests = new Map(approvedPlan.tests.map(test => [test.id, test]));
  const components = new Map(submitted.components.map(component => [component.id, component]));
  if (approvedPlan.requirements.length !== properties.size ||
      approvedPlan.requirements.some(requirement => !properties.has(requirement.id))) {
    throw Error('Traceability requirements must match the whole-system property manifest');
  }
  const byTest = new Map();
  for (const binding of approvedBindings) {
    const test = tests.get(binding?.testId);
    const component = components.get(binding?.componentId);
    if (!test || !component || byTest.has(test.id) ||
        binding.revisionSha256 !== approvedPlan.revisionSha256 ||
        binding.definitionSha256 !== test.definitionSha256 || binding.environmentId !== test.environmentId ||
        component.revisionSha256 !== propertyTrace.revisionSha256 ||
        !test.requirementIds.every(id => properties.get(id).components.some(link => link.id === component.id))) {
      throw Error('Test binding is outside the registered property scope');
    }
    byTest.set(test.id, component.id);
  }
  const formalByProperty = new Map();
  for (const property of submitted.propertyManifest.properties) {
    const formalIds = property.formalComponentIds ?? property.componentIds.filter(id =>
      components.get(id)?.formalRunId !== undefined || components.get(id)?.formalEvidenceSha256 !== undefined);
    if (!Array.isArray(formalIds) || formalIds.length > property.componentIds.length ||
        new Set(formalIds).size !== formalIds.length || !Array.from(formalIds).every(id => property.componentIds.includes(id))) {
      throw Error('Formal component is outside the registered property scope');
    }
    formalByProperty.set(property.id, [...formalIds].sort());
  }
  let formalCycleSha256,registeredScopeDigest;
  if(projectScope&&formalEvidence!==undefined){
    if(!sameProjectExecutionScope(projectScope,normalizeProjectExecutionScope(typeof journal?.scope==='function'?journal.scope():null))||
       typeof journal?.findPlanRun!=='function')throw Error('Scoped formal runtime review requires the registered cycle journal');
    const scopeContextSha256=wholeSystemScopeContextSha256({projectScope,properties:propertyTrace.properties,
      componentByTest:byTest,formalByProperty});
    formalCycleSha256=wholeSystemFormalCycleSha256({cycleId,planSha256:approvedPlan.planSha256,scopeContextSha256});
    registeredScopeDigest=journalPlanScopeDigest(approvedPlan.planSha256,
      new Map(approvedBindings.map(binding=>[binding.testId,binding.profileId])),scopeContextSha256);
  }
  const verifier = projectScope
    ? createReviewedPythonProjectTraceVerifier({bindings: approvedBindings, runtime, scope:projectScope})
    : createReviewedNodeTraceVerifier({bindings: approvedBindings, runtime});
  const runtimeReferences = new Map();
  for (const component of components.values()) {
    if (!Object.hasOwn(component, 'runtimeEvidence')) continue;
    const references = component.runtimeEvidence;
    if (!Array.isArray(references) || references.length > 500) throw Error('Invalid runtime evidence references');
    const byTestId = new Map();
    for (const reference of references) {
      if (!validId(reference?.testId) || !validDigest(reference.evidenceSha256) || byTestId.has(reference.testId) ||
          byTest.get(reference.testId) !== component.id) {
        throw Error('Invalid runtime evidence reference');
      }
      byTestId.set(reference.testId, reference.evidenceSha256);
    }
    runtimeReferences.set(component.id, byTestId);
  }
  // Reject malformed plans and unauthorized scope before any catalog lookup.
  const formalOptions = formalEvidence === undefined ? undefined : {...formalEvidence,
    ...(projectScope?{projectScope,cycleSha256:formalCycleSha256,formalByProperty}:{}),
  };
  const initialReport = formalOptions === undefined
    ? assessment : await assessWholeSystemFormalEvidence(submitted, formalOptions);
  const trace = await evaluateTraceability({
    plan: approvedPlan,
    observations: submitted.runtimeObservations,
    verifyObservation(observation, test, revisionSha256) {
      const componentId = byTest.get(test.id);
      const digest = projectScope ? observation.evidence?.evidenceId : observation.evidence?.reportSha256;
      if (!validId(componentId) || !validDigest(digest)) return false;
      const component = components.get(componentId);
      const references = runtimeReferences.get(componentId);
      const expected = references ? references.get(test.id) : component.evidenceSha256;
      if(expected!==digest)return false;
      if(registeredScopeDigest!==undefined){
        const job=journal.findPlanRun({cycleId,scopeDigest:registeredScopeDigest,testId:test.id});
        if(job?.integrity!==true||job.state!=='VERIFIED'||job.runId!==observation.evidence?.runId||
           JSON.stringify(job.result?.observation)!==JSON.stringify(observation.evidence))return false;
      }
      return verifier(observation, test, revisionSha256);
    },
  });
  const report = formalOptions === undefined ? initialReport
    : await revalidateFormalEvidence(submitted, formalOptions, initialReport);
  const unresolvedRequirements = [];
  for (const property of report.propertyTrace.properties) {
    const requirement = trace.requirements.find(item => item.id === property.id);
    const runtimeTests = requirement.checks.map(check => ({
      ...check, componentId:byTest.get(check.testId) ?? null,
    }));
    const covered = new Set(runtimeTests.filter(test => test.status === 'PASSED').map(test => test.componentId));
    const unresolvedComponents = property.components.filter(link => !covered.has(link.id)).map(link => link.id);
    const formalLinks = property.components.filter(link => formalByProperty.get(property.id).includes(link.id));
    const formalComplete = formalLinks.every(link => link.status === 'MODEL_EVIDENCE_REVIEWED');
    const modelCounterexample = formalLinks.some(link => link.status === 'MODEL_COUNTEREXAMPLE' || link.formalRevalidation?.previouslyObservedCounterexample);
    property.reviewedRuntime = {status:requirement.status, tests:runtimeTests, unresolvedComponents};
    property.evidenceStatus = requirement.status === 'FAILED' || modelCounterexample ? 'REVIEWED_FINDING'
      : requirement.status === 'PASSED' && unresolvedComponents.length === 0 && formalComplete
        ? 'DECLARED_CHECKS_REVIEWED' : 'UNRESOLVED';
    if (property.evidenceStatus !== 'DECLARED_CHECKS_REVIEWED') {
      unresolvedRequirements.push({id:property.id,status:property.evidenceStatus});
    }
  }
  return {
    ...report, propertyTrace:{...report.propertyTrace,runtimePlanSha256:trace.planSha256,
      ...(formalCycleSha256?{formalCycleSha256}:{})},
    unresolvedRequirements,
  };
}
