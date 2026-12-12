import test from 'node:test';
import assert from 'node:assert/strict';
import {assessSpecificationStructure as assess} from '../src/specification-structure.js';

const clause = (id, obligation, extra = {}) => ({
  id, subject: 'ledger', obligation, object: 'retention', authority: 'owner specification', ...extra,
});

test('a structured clause does not claim completeness or decide vacuity', () => {
  const result = assess([clause('keep', 'MUST')]);
  assert.equal(result.status, 'SPECIFICATION_STRUCTURE_RECORDED');
  assert.equal(result.completeness, 'NOT_CLAIMED');
  assert.equal(result.vacuity, 'NOT_ASSESSED');
  assert.equal(result.counts.structured, 1);
  assert.equal(result.productionReady, false);
  assert.equal(result.deploymentAuthorized, false);
});

test('contradiction, ambiguity and missing authority stay open', () => {
  const contradicted = assess([clause('keep', 'MUST'), clause('drop', 'MUST_NOT')]);
  assert.equal(contradicted.status, 'SPECIFICATION_CONTRADICTION');
  assert.equal(contradicted.counts.contradiction, 2);
  assert.equal(contradicted.completeness, 'NOT_CLAIMED');
  const ambiguous = assess([clause('keep', 'UNSPECIFIED')]);
  assert.equal(ambiguous.status, 'SPECIFICATION_GAPS');
  assert.equal(ambiguous.counts.ambiguous, 1);
  const unauthorised = assess([clause('keep', 'MUST', {authority: ''})]);
  assert.equal(unauthorised.counts.missingAuthority, 1);
  assert.equal(unauthorised.vacuity, 'NOT_ASSESSED');
});

test('different objects are not a contradiction', () => {
  const result = assess([clause('keep', 'MUST'), clause('export', 'MUST_NOT', {object: 'export'})]);
  assert.equal(result.status, 'SPECIFICATION_STRUCTURE_RECORDED');
  assert.equal(result.counts.contradiction, 0);
});

test('rejects source text and a duplicate identifier', () => {
  assert.throws(() => assess([clause('keep', 'MUST'), clause('keep', 'MUST_NOT')]));
  assert.throws(() => assess([{...clause('keep', 'MUST'), source: 'return true'}]));
  assert.throws(() => assess([clause('keep', 'SHOULD')]));
});
