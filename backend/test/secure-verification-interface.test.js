import assert from 'node:assert/strict';
import {test} from 'node:test';
import {assessSecureObservation, describeSecureVerificationInterface, SECURE_OBSERVATIONS} from '../src/secure-verification-interface.js';

const digest = 'ab'.repeat(32);

test('the Secure interface names five observations and qualifies none', () => {
  const described = describeSecureVerificationInterface();
  assert.deepEqual(described.observations.map(item => item.id), [...SECURE_OBSERVATIONS]);
  assert.equal(described.observations.every(item => item.status === 'NOT_QUALIFIED' && item.implementationLinked === false), true);
  assert.equal(described.qualification, 'NOT_QUALIFIED');
  assert.equal(described.repositoryModified, false);
  assert.equal(described.fv07, 'RESERVED');
  assert.equal(described.releaseAuthorized, false);
});

test('a supplied Secure statement stays unqualified and cannot upgrade a proof', () => {
  const result = assessSecureObservation({
    id: 'capability-isolation', sourceSha256: digest, statement: 'Capability use stays inside the recorded guard.'
  });
  assert.equal(result.status, 'NOT_QUALIFIED');
  assert.equal(result.reason, 'OBSERVATION_NOT_INDEPENDENTLY_REPRODUCED');
  assert.equal(result.implementationLinked, false);
  assert.equal(result.repositoryModified, false);
  assert.equal(result.productionReady, false);
  assert.equal(result.fv07, 'RESERVED');
  assert.throws(() => assessSecureObservation({
    id: 'containment', sourceSha256: digest, statement: 'The guest cannot leave its boundary.', implementationLinked: true
  }), /Secure observation rejected/);
  assert.throws(() => assessSecureObservation({
    id: 'containment', sourceSha256: digest, statement: 'The guest cannot leave its boundary.', releaseAuthorized: true
  }), /Secure observation rejected/);
  assert.throws(() => assessSecureObservation({
    id: 'kernel-proof', sourceSha256: digest, statement: 'This is not a published observation class.'
  }), /Unknown Secure observation/);
  assert.throws(() => assessSecureObservation({
    id: 'protected-recovery', sourceSha256: 'not-a-digest', statement: 'Recovery keeps the prior checkpoint.'
  }), /Secure source digest required/);
});
