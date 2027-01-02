import assert from 'node:assert/strict';
import {test} from 'node:test';
import {assessWholeSystem, assessWholeSystemReviewedRuntime} from '../src/whole-system-assurance.js';
import {createTraceabilityPlan} from '../src/requirement-traceability.js';

const component = {
  id: 'python-bounded-flow',
  language: 'python',
  status: 'UNRESOLVED_REMAINS',
  executed: false,
  semanticAnalysis: 'NOT_IMPLEMENTED',
  proof: 'NOT_A_PROOF',
  wholeSystem: 'NOT_ASSURED',
  runStatus: 'NOT_EXECUTED',
};

test('partial flow evidence cannot become whole-system assurance', () => {
  const report = assessWholeSystem({
    components: [component],
    catalogSemanticAnalysis: 'NOT_IMPLEMENTED',
  });
  assert.equal(report.wholeSystem, 'NOT_ASSURED');
  assert.equal(report.proof, 'NOT_A_PROOF');
  assert.equal(report.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(report.productionReady, false);
  assert.equal(report.executed, false);
  assert.equal(report.runStatus, 'NOT_EXECUTED');
  assert.equal(report.coverage.aggregation, 'REFUSED');
  assert.deepEqual(report.components, [{
    id: 'python-bounded-flow',
    language: 'python',
    status: 'UNRESOLVED_REMAINS',
  }]);
  assert.ok(report.gaps.some(gap => gap.id === 'LANG-50' && gap.status === 'NOT_ASSURED'));
  assert.ok(report.gaps.some(gap => gap.id === 'LANG-29' && gap.status === 'PARTIAL_NOT_QUALIFIED'));
  assert.ok(report.gaps.some(gap => gap.id === 'LANG-36' && gap.status === 'PARTIAL_NOT_QUALIFIED'));
  assert.ok(report.gaps.some(gap => gap.id === 'LANG-46' && gap.status === 'PARTIAL_NOT_QUALIFIED'));
  assert.ok(report.gaps.some(gap => gap.id === 'LANG-05' && gap.status === 'NOT_IMPLEMENTED'));
  assert.ok(report.gaps.some(gap => gap.id === 'FV-07' && gap.status === 'PENDING'));
  assert.ok(report.gaps.some(gap => gap.id === 'HOST_CONTAINMENT' && gap.status === 'OUTSTANDING'));
  assert.ok(report.gaps.some(gap => gap.id === 'KEY_CUSTODY' && gap.status === 'OUTSTANDING'));
  assert.ok(report.gaps.some(gap => gap.id === 'TI-09' && gap.status === 'NOT_INDEPENDENTLY_QUALIFIED'));
  assert.ok(report.gaps.some(gap => gap.id === 'TI-12' && gap.status === 'NOT_INDEPENDENTLY_QUALIFIED'));
  assert.equal(report.gaps.filter(gap => gap.id.startsWith('TI-')).length, 12);
  assert.ok(report.gaps.some(gap => gap.id === 'MATH-TOOLCHAIN' && gap.status === 'FAIL_CLOSED'));
  assert.ok(report.gaps.some(gap => gap.id === 'FV-TOOL-ISABELLE-HOL' && gap.status === 'NOT_QUALIFIED'));
  assert.ok(report.gaps.some(gap => gap.id === 'FV-TOOL-SEL4-L4V' && gap.status === 'NOT_QUALIFIED'));
  assert.ok(report.gaps.some(gap => gap.id === 'EXTERNAL_RELEASE_AUTHORIZATION' && gap.status === 'TRILLIONOS_SECURITY_REQUIRED'));
  assert.equal(report.gaps.some(gap => gap.status === 'QUALIFIED'), false);
});

test('stronger component or catalog claims are rejected', () => {
  assert.throws(
    () => assessWholeSystem({components: [], catalogSemanticAnalysis: 'IMPLEMENTED'}),
    /cannot upgrade catalog semantic analysis/,
  );
  assert.throws(
    () => assessWholeSystem({
      components: [{...component, wholeSystem: 'ASSURED'}],
      catalogSemanticAnalysis: 'NOT_IMPLEMENTED',
    }),
    /stronger claim/,
  );
  assert.throws(
    () => assessWholeSystem({
      components: [{...component, executed: true}],
      catalogSemanticAnalysis: 'NOT_IMPLEMENTED',
    }),
    /stronger claim/,
  );
  assert.throws(
    () => assessWholeSystem({
      components: [{...component, proof: 'PROVED'}],
      catalogSemanticAnalysis: 'NOT_IMPLEMENTED',
    }),
    /stronger claim/,
  );
});

test('traces required properties to revision-bound evidence references and reports gaps', () => {
  const revisionSha256 = 'a'.repeat(64);
  const evidenceSha256 = 'b'.repeat(64);
  const report = assessWholeSystem({
    catalogSemanticAnalysis: 'NOT_IMPLEMENTED',
    components: [
      {...component, revisionSha256, evidenceSha256},
      {...component, id: 'worker-isolation', revisionSha256: 'c'.repeat(64), evidenceSha256},
      {...component, id: 'review'}
    ],
    propertyManifest: {
      revisionSha256,
      properties: [{id: 'worker-containment', componentIds: [
        'python-bounded-flow', 'worker-isolation', 'review', 'host-isolation'
      ], assumptions: ['Dedicated reviewer identity']}]
    }
  });
  assert.equal(report.wholeSystem, 'NOT_ASSURED');
  assert.deepEqual(report.propertyTrace, {
    revisionSha256, independentVerification: 'NOT_PERFORMED',
    properties: [{
      id: 'worker-containment', status: 'NOT_ASSURED', assumptions: ['Dedicated reviewer identity'],
      components: [
        {id: 'python-bounded-flow', status: 'EVIDENCE_REFERENCE_RECORDED', evidenceSha256},
        {id: 'worker-isolation', status: 'REVISION_MISMATCH', evidenceSha256: null},
        {id: 'review', status: 'MISSING_EVIDENCE_REFERENCE', evidenceSha256: null},
        {id: 'host-isolation', status: 'MISSING_COMPONENT', evidenceSha256: null}
      ]
    }]
  });
});

test('refuses ambiguous property and component identities', () => {
  const property = {id: 'recovery', componentIds: ['python-bounded-flow'], assumptions: []};
  const input = {
    catalogSemanticAnalysis: 'NOT_IMPLEMENTED', components: [component],
    propertyManifest: {revisionSha256: 'a'.repeat(64), properties: [property]}
  };
  assert.throws(() => assessWholeSystem({...input, components: [component, component]}), /duplicate component/i);
  assert.throws(() => assessWholeSystem({...input,
    propertyManifest: {...input.propertyManifest, properties: [property, property]}}), /duplicate property/i);
});

test('matches a formal model and separate runtime receipts to the same property without substituting digests', async () => {
  const revisionSha256 = 'a'.repeat(64);
  const formalDigest = 'b'.repeat(64);
  const runtimeDigests = ['c'.repeat(64), 'd'.repeat(64)];
  const definitionSha256 = 'e'.repeat(64);
  const id = 'interface-compatibility';
  const tests = ['client', 'server'].map(testId => ({
    id: testId, definitionSha256, environmentId: 'qemu-node-v1', requirementIds: [id],
  }));
  const plan = createTraceabilityPlan({revisionSha256, requirements: [{id, title: 'Compatible interface'}], tests});
  const bindings = tests.map(test => ({
    testId: test.id, environmentId: test.environmentId, componentId: component.id,
    profileId: 'protected-runtime', revisionSha256, definitionSha256,
  }));
  const runtimeObservations = tests.map((test, index) => ({
    testId: test.id, evidenceId: test.id, revisionSha256, definitionSha256,
    environmentId: test.environmentId, status: 'PASSED', evidence: {
      runId: test.id, evidenceId: test.id, status: 'PASSED', reportSha256: runtimeDigests[index],
    },
  }));
  const input = {
    components: [{...component, revisionSha256, formalEvidenceSha256: formalDigest, formalRunId: 'model-run',
      runtimeEvidence: tests.map((test, index) => ({testId: test.id, evidenceSha256: runtimeDigests[index]}))}],
    catalogSemanticAnalysis: 'NOT_IMPLEMENTED',
    propertyManifest: {revisionSha256, properties: [{id, componentIds: [component.id], assumptions: []}]},
    runtimeObservations,
  };
  const options = {
    plan, bindings, runtime: {verifyStored: async (observation, expected) => observation.runId === expected.runId &&
      observation.reportSha256 === runtimeDigests[tests.findIndex(test => test.id === expected.runId)]},
    formalEvidence: {catalog: {get: async () => ({
      runId: 'model-run', evidenceSha256: formalDigest, revisionSha256, requirementIds: [id],
      review: 'INDEPENDENTLY_REPRODUCED', status: 'PROVEN_WITHIN_STATED_ASSUMPTIONS',
    })}},
  };
  const report = await assessWholeSystemReviewedRuntime(input, options);
  const [property] = report.propertyTrace.properties;
  assert.equal(property.components[0].status, 'MODEL_EVIDENCE_REVIEWED');
  assert.equal(property.reviewedRuntime.status, 'PASSED');
  assert.deepEqual(property.reviewedRuntime.unresolvedComponents, []);
  assert.equal(property.evidenceStatus, 'DECLARED_CHECKS_REVIEWED');
  assert.deepEqual(report.unresolvedRequirements, []);
  assert.equal(report.wholeSystem, 'NOT_ASSURED');

  const incomplete = structuredClone(input);
  incomplete.propertyManifest.properties[0].componentIds.push('unreviewed-service');
  const gap = await assessWholeSystemReviewedRuntime(incomplete, options);
  assert.equal(gap.propertyTrace.properties[0].reviewedRuntime.status, 'PASSED');
  assert.deepEqual(gap.propertyTrace.properties[0].reviewedRuntime.unresolvedComponents, ['unreviewed-service']);
  assert.deepEqual(gap.unresolvedRequirements, [{id, status: 'UNRESOLVED'}]);

  // A formal obligation cannot be silently satisfied by a runtime pass.
  const noFormal = await assessWholeSystemReviewedRuntime(input, {...options, formalEvidence:undefined});
  assert.equal(noFormal.propertyTrace.properties[0].evidenceStatus, 'UNRESOLVED');
  const counterexample = await assessWholeSystemReviewedRuntime(input, {...options,
    formalEvidence:{catalog:{get:async()=>({
      runId:'model-run', evidenceSha256:formalDigest, revisionSha256, requirementIds:[id],
      review:'INDEPENDENTLY_REPRODUCED',status:'DISPROVEN_WITH_COUNTEREXAMPLE',
    })}},
  });
  assert.equal(counterexample.propertyTrace.properties[0].evidenceStatus, 'REVIEWED_FINDING');
  assert.deepEqual(counterexample.unresolvedRequirements,[{id,status:'REVIEWED_FINDING'}]);

  // Reject a caller that maps the exact signed receipt to an absent component
  // or leaves a manifest property out of the canonical plan.
  await assert.rejects(assessWholeSystemReviewedRuntime(input,{...options,bindings:[
    {...bindings[0],componentId:'foreign-component'},bindings[1],
  ]}), /outside the registered property scope/);
  const missingRequirement = structuredClone(input);
  missingRequirement.propertyManifest.properties.push({id:'other-property',componentIds:[component.id],assumptions:[]});
  await assert.rejects(assessWholeSystemReviewedRuntime(missingRequirement,options), /requirements must match/);

  const swapped = structuredClone(input);
  swapped.components[0].runtimeEvidence.reverse();
  swapped.components[0].runtimeEvidence.forEach((reference, index) => { reference.testId = tests[index].id; });
  assert.equal((await assessWholeSystemReviewedRuntime(swapped, options)).propertyTrace.properties[0].reviewedRuntime.status, 'UNVERIFIED');
});
