import assert from 'node:assert/strict';
import {test} from 'node:test';
import {assessWholeSystem} from '../src/whole-system-assurance.js';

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
