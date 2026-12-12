import assert from 'node:assert/strict';
import {test} from 'node:test';
import {assessSecurityObservation, describeSecurityVerificationInterface, SECURITY_OBSERVATIONS} from '../src/security-verification-interface.js';

const digest = 'ab'.repeat(32);

test('the Security interface names five observations and qualifies none', () => {
  const described = describeSecurityVerificationInterface();
  assert.deepEqual(described.observations.map(item => item.id), [...SECURITY_OBSERVATIONS]);
  assert.equal(described.observations.every(item => item.status === 'NOT_QUALIFIED' && item.implementationLinked === false), true);
  assert.equal(described.qualification, 'NOT_QUALIFIED');
  assert.equal(described.repositoryModified, false);
  assert.equal(described.fv07, 'RESERVED');
  assert.equal(described.releaseAuthorized, false);
});

test('a supplied Secure statement stays unqualified and cannot upgrade a proof', () => {
  const result = assessSecurityObservation({
    id: 'capability-isolation', sourceSha256: digest, statement: 'Capability use stays inside the recorded guard.'
  });
  assert.equal(result.status, 'NOT_QUALIFIED');
  assert.equal(result.reason, 'OBSERVATION_NOT_INDEPENDENTLY_REPRODUCED');
  assert.equal(result.implementationLinked, false);
  assert.equal(result.repositoryModified, false);
  assert.equal(result.productionReady, false);
  assert.equal(result.fv07, 'RESERVED');
  assert.throws(() => assessSecurityObservation({
    id: 'containment', sourceSha256: digest, statement: 'The guest cannot leave its boundary.', implementationLinked: true
  }), /Security observation rejected/);
  assert.throws(() => assessSecurityObservation({
    id: 'containment', sourceSha256: digest, statement: 'The guest cannot leave its boundary.', releaseAuthorized: true
  }), /Security observation rejected/);
  assert.throws(() => assessSecurityObservation({
    id: 'kernel-proof', sourceSha256: digest, statement: 'This is not a published observation class.'
  }), /Unknown Security observation/);
  assert.throws(() => assessSecurityObservation({
    id: 'protected-recovery', sourceSha256: 'not-a-digest', statement: 'Recovery keeps the prior checkpoint.'
  }), /Security source digest required/);
});
