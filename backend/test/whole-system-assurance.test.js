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
