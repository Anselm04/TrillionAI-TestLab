import test from 'node:test';
import assert from 'node:assert/strict';
import {assessComplianceEvidence as assess} from '../src/compliance-evidence-accounting.js';

const control = (id, extra = {}) => ({
  id,
  documentPresent: true,
  independentlyTested: true,
  revisionBound: true,
  intact: true,
  fresh: true,
  complete: true,
  exportVerified: true,
  ...extra,
});

test('independent evidence is not a claim that the document is the control', () => {
  const result = assess([control('retention'), control('access', {documentPresent: false})]);
  assert.equal(result.status, 'EVIDENCE_RECORDED');
  assert.equal(result.documentsAreNotControls, true);
  assert.equal(result.effectivenessClaim, false);
  assert.equal(result.counts.recorded, 2);
  assert.equal(result.productionReady, false);
  assert.equal(result.deploymentAuthorized, false);
});

test('a document without an independent test is not effectiveness', () => {
  const result = assess([control('retention', {independentlyTested: false})]);
  assert.equal(result.status, 'EVIDENCE_INCOMPLETE');
  assert.equal(result.counts.documentOnly, 1);
  assert.equal(result.effectivenessClaim, false);
  const absent = assess([control('retention', {documentPresent: false, independentlyTested: false})]);
  assert.equal(absent.counts.missing, 1);
});

test('broken integrity fails and stale evidence stays incomplete', () => {
  assert.equal(assess([control('retention', {intact: false})]).status, 'EVIDENCE_FAILED');
  assert.equal(assess([control('retention', {fresh: false})]).counts.incomplete, 1);
  assert.equal(assess([control('retention', {exportVerified: false})]).status, 'EVIDENCE_INCOMPLETE');
  assert.equal(assess([control('retention', {complete: false, intact: false})]).counts.integrityFailure, 1);
});

test('rejects a duplicated or documentary-only shape', () => {
  assert.throws(() => assess([control('retention'), control('retention')]));
  assert.throws(() => assess([{id: 'retention', documentPresent: true}]));
});
