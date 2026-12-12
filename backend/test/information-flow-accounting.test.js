import test from 'node:test';
import assert from 'node:assert/strict';
import {assessInformationFlow as assess} from '../src/information-flow-accounting.js';

const flow = (id, source, sink, authorized) => ({id, source, sink, authorized});

test('an authorized sensitive flow is not a cross-language proof', () => {
  const result = assess([
    flow('public-log', 'PUBLIC', 'log', false),
    flow('export', 'SENSITIVE', 'customer-export', true),
  ]);
  assert.equal(result.status, 'INFORMATION_FLOW_RECORDED');
  assert.equal(result.proof, 'NOT_A_PROOF');
  assert.equal(result.crossLanguage, 'NOT_ASSESSED');
  assert.equal(result.counts.authorized, 1);
  assert.equal(result.counts.public, 1);
  assert.equal(result.productionReady, false);
  assert.equal(result.deploymentAuthorized, false);
});

test('an unauthorized sensitive sink fails and an unknown decision stays incomplete', () => {
  const leaked = assess([flow('export', 'SENSITIVE', 'public-log', false)]);
  assert.equal(leaked.status, 'INFORMATION_FLOW_FAILED');
  assert.equal(leaked.counts.leak, 1);
  assert.equal(leaked.proof, 'NOT_A_PROOF');
  const unknown = assess([flow('export', 'SENSITIVE', 'archive', 'UNKNOWN')]);
  assert.equal(unknown.status, 'INFORMATION_FLOW_INCOMPLETE');
  assert.equal(unknown.counts.unresolved, 1);
});

test('public observations alone do not record a privacy result', () => {
  const result = assess([flow('public-log', 'PUBLIC', 'log', true)]);
  assert.equal(result.status, 'INFORMATION_FLOW_INCOMPLETE');
  assert.equal(result.counts.public, 1);
  assert.equal(result.crossLanguage, 'NOT_ASSESSED');
});

test('rejects source text and an unstated authorization', () => {
  assert.throws(() => assess([{...flow('export', 'SENSITIVE', 'archive', true), sourceText: 'secret'}]));
  assert.throws(() => assess([flow('export', 'SENSITIVE', 'archive', 'MAYBE')]));
  assert.throws(() => assess([flow('export', 'SECRET', 'archive', true)]));
});
