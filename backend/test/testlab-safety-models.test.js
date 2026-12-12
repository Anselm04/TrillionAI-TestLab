import assert from 'node:assert/strict';
import {test} from 'node:test';
import {checkReachability, normalizeFormalModel} from '../src/formal-model.js';
import {testlabSafetyModel, testlabSafetyProperties} from '../src/testlab-safety-models.js';

const revision = 'a'.repeat(64);

test('TestLab safety models close and their bypass mutations produce counterexamples', () => {
  assert.deepEqual([...testlabSafetyProperties], [
    'security', 'isolation', 'authorization', 'evidence-integrity', 'recovery', 'non-bypassability'
  ]);
  for (const property of testlabSafetyProperties) {
    const safe = checkReachability(normalizeFormalModel(testlabSafetyModel(property, {revisionSha256: revision})));
    const faulty = checkReachability(normalizeFormalModel(testlabSafetyModel(property, {revisionSha256: revision, faulty: true})));
    assert.equal(safe.status, 'FIXED_POINT', property);
    assert.ok(safe.states >= 2, property);
    assert.equal(faulty.status, 'COUNTEREXAMPLE', property);
    assert.equal(faulty.trace.at(-1).action === null, false, property);
  }
});
